//! `GET /v1/ssh`: `404` while off, origin, upgrade and rate limit before the
//! upgrade; then `auth` → `ready` → `connect` → `connected`, and from there
//! only binary messages in both directions. Failures close with a code
//! whose name is the close reason. Host, port and addresses are never logged.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::{Message, Utf8Bytes, WebSocket, WebSocketUpgrade};
use axum::http::HeaderMap;
use axum::response::Response;
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::{Instant, interval_at, sleep_until, timeout_at};

use super::host::{self, Host};
use super::{DialError, Dialed, SshRelay};
use crate::app::App;
use crate::auth::origin::{self, Origin};
use crate::auth::{AuthSession, ClientIp, NoQuery};
use crate::error::{ApiError, ApiResult, ErrorCode};
use crate::events::hub::{CloseReason, RelayRegistration};
use crate::events::socket::{
    self as events, MAX_TEXT, authenticate, send, send_close, still_valid,
};
use crate::ratelimit::{Bucket, Quota};

/// Largest binary message a client may send.
pub const MAX_CLIENT_MESSAGE: usize = 64 * 1024;
/// Largest binary message the server sends.
pub const MAX_SERVER_MESSAGE: usize = 32 * 1024;
/// Messages above this end the connection inside tungstenite already; up to
/// it the relay answers `1009` itself.
const MAX_FRAME: usize = 2 * MAX_CLIENT_MESSAGE;
/// Messages from the host waiting for the client: 256 KiB in flight.
const TO_CLIENT_QUEUE: usize = 8;
/// Messages from the client waiting for the host: 256 KiB in flight.
const TO_HOST_QUEUE: usize = 4;

pub mod close {
    pub use crate::events::socket::close::{
        AUTH_TIMEOUT, GOING_AWAY, INTERNAL, NORMAL, TOO_BIG, TOO_MANY, UNAUTHORIZED,
    };
    pub const INVALID_MESSAGE: u16 = 4400;
    pub const TARGET_NOT_ALLOWED: u16 = 4403;
    pub const TARGET_UNKNOWN: u16 = 4404;
    pub const IDLE: u16 = 4410;
    pub const TARGET_REFUSED: u16 = 4502;
    pub const TARGET_TIMEOUT: u16 = 4504;
    pub const NOT_SSH: u16 = 4505;
}

/// The close reason: the name of the code where the API gives one.
fn reason(code: u16) -> &'static str {
    match code {
        close::INVALID_MESSAGE => "invalid_message",
        close::TARGET_NOT_ALLOWED => "target_not_allowed",
        close::TARGET_UNKNOWN => "target_unknown",
        close::TARGET_REFUSED => "target_refused",
        close::TARGET_TIMEOUT => "target_timeout",
        close::NOT_SSH => "not_ssh",
        _ => "",
    }
}

fn dial_code(error: DialError) -> u16 {
    match error {
        DialError::NotAllowed => close::TARGET_NOT_ALLOWED,
        DialError::Unknown => close::TARGET_UNKNOWN,
        DialError::Refused => close::TARGET_REFUSED,
        DialError::Timeout => close::TARGET_TIMEOUT,
        DialError::NotSsh => close::NOT_SSH,
    }
}

pub async fn connect(
    State(app): State<Arc<App>>,
    ip: ClientIp,
    _: NoQuery,
    headers: HeaderMap,
    upgrade: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> ApiResult<Response> {
    if app.ssh.is_none() {
        return Err(ApiError::new(ErrorCode::FeatureDisabled));
    }
    if origin::check(&headers, &app.config.server.allowed_origins) == Origin::Forbidden {
        return Err(ApiError::new(ErrorCode::Forbidden));
    }
    let upgrade =
        upgrade.map_err(|_| ApiError::parameter("Upgrade", "not a WebSocket upgrade request"))?;
    app.limit(
        Bucket::Ssh,
        &ip.limit_key(),
        Quota::per_minute(app.config.rate_limits.ssh_per_ip_per_min),
    )?;
    Ok(upgrade
        .max_message_size(MAX_FRAME)
        .max_frame_size(MAX_FRAME)
        .on_upgrade(move |socket| run(app, socket)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConnectMessage {
    #[serde(rename = "type")]
    kind: String,
    host: String,
    port: u16,
}

/// How a relay connection ends.
enum End {
    Close(u16),
    /// The client is gone; nothing to send.
    Gone,
}

impl From<events::End> for End {
    fn from(end: events::End) -> Self {
        match end {
            events::End::Close(code) => End::Close(code),
            events::End::Revoked => End::Close(close::UNAUTHORIZED),
            events::End::Gone => End::Gone,
        }
    }
}

fn closed(reason: CloseReason) -> End {
    End::Close(match reason {
        CloseReason::Revoked => close::UNAUTHORIZED,
        CloseReason::Shutdown => close::GOING_AWAY,
        CloseReason::QueueFull => close::INTERNAL,
    })
}

async fn run(app: Arc<App>, mut socket: WebSocket) {
    let end = match authenticate(&app, &mut socket, close::INVALID_MESSAGE).await {
        Ok(session) => attach(&app, &mut socket, &session).await,
        Err(end) => end.into(),
    };
    if let End::Close(code) = end {
        send_close(&app, &mut socket, code, reason(code)).await;
    }
}

async fn attach(app: &App, socket: &mut WebSocket, session: &AuthSession) -> End {
    let Some(relay) = app.ssh.as_ref() else {
        return End::Close(close::INTERNAL);
    };
    let limit =
        usize::try_from(app.config.limits.ssh_connections_per_account).unwrap_or(usize::MAX);
    let Some(registration) = app
        .hub
        .register_relay(&session.user_id, &session.session_id, limit)
    else {
        return End::Close(close::TOO_MANY);
    };
    // A revocation between the token check and the registration would be missed.
    let end = match still_valid(app, &session.session_id).await {
        Ok(true) => {
            let ready = Message::Text(Utf8Bytes::from_static(r#"{"type":"ready"}"#));
            if send(app, socket, ready).await {
                serve(app, relay, socket, session, &registration).await
            } else {
                End::Gone
            }
        }
        Ok(false) => End::Close(close::UNAUTHORIZED),
        Err(_) => End::Close(close::INTERNAL),
    };
    app.hub.unregister(&session.user_id, registration.id);
    end
}

async fn serve(
    app: &App,
    relay: &SshRelay,
    socket: &mut WebSocket,
    session: &AuthSession,
    registration: &RelayRegistration,
) -> End {
    let (host, port) = match target(relay, socket, registration).await {
        Ok(target) => target,
        Err(end) => return end,
    };
    if app
        .limit(
            Bucket::SshConnect,
            &session.user_id,
            Quota::per_minute(app.config.rate_limits.ssh_connect_per_account_per_min),
        )
        .is_err()
    {
        return End::Close(close::TOO_MANY);
    }
    let dialed = {
        let dial = relay.dial(&host, port);
        tokio::pin!(dial);
        loop {
            tokio::select! {
                result = &mut dial => break result,
                reason = registration.close.wait() => return closed(reason),
                incoming = socket.recv() => match incoming {
                    None | Some(Err(_)) | Some(Ok(Message::Close(_))) => return End::Gone,
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                    Some(Ok(Message::Text(text))) if text.len() > MAX_TEXT => {
                        return End::Close(close::TOO_BIG);
                    }
                    // Only one `connect`, and no bytes before `connected`.
                    Some(Ok(Message::Text(_) | Message::Binary(_))) => {
                        return End::Close(close::INVALID_MESSAGE);
                    }
                },
            }
        }
    };
    match dialed {
        Ok(dialed) => forward(app, relay, socket, registration, dialed).await,
        Err(error) => End::Close(dial_code(error)),
    }
}

/// Waits for the `connect` message.
async fn target(
    relay: &SshRelay,
    socket: &mut WebSocket,
    registration: &RelayRegistration,
) -> Result<(Host, u16), End> {
    let deadline = Instant::now() + relay.timings.connect_message;
    loop {
        let incoming = tokio::select! {
            reason = registration.close.wait() => return Err(closed(reason)),
            incoming = timeout_at(deadline, socket.recv()) => match incoming {
                Err(_) => return Err(End::Close(close::AUTH_TIMEOUT)),
                Ok(incoming) => incoming,
            },
        };
        match incoming {
            None | Some(Err(_)) | Some(Ok(Message::Close(_))) => return Err(End::Gone),
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
            Some(Ok(Message::Text(text))) if text.len() > MAX_TEXT => {
                return Err(End::Close(close::TOO_BIG));
            }
            Some(Ok(Message::Text(text))) => {
                let message: ConnectMessage = serde_json::from_str(text.as_str())
                    .map_err(|_| End::Close(close::INVALID_MESSAGE))?;
                let host = host::parse(&message.host)
                    .filter(|_| message.kind == "connect" && message.port != 0)
                    .ok_or(End::Close(close::INVALID_MESSAGE))?;
                return Ok((host, message.port));
            }
            Some(Ok(Message::Binary(_))) => return Err(End::Close(close::INVALID_MESSAGE)),
        }
    }
}

/// Forwards bytes until one side ends, the session is revoked or nothing
/// moves for too long.
async fn forward(
    app: &App,
    relay: &SshRelay,
    socket: &mut WebSocket,
    registration: &RelayRegistration,
    dialed: Dialed,
) -> End {
    let Dialed { stream, head } = dialed;
    let connected = Message::Text(Utf8Bytes::from_static(r#"{"type":"connected"}"#));
    if !send(app, socket, connected).await {
        return End::Gone;
    }
    if !head.is_empty() && !send(app, socket, Message::Binary(Bytes::from(head))).await {
        return End::Gone;
    }
    let (mut from_host, mut to_host_stream) = stream.into_split();
    let (to_client_tx, mut to_client) = mpsc::channel::<Bytes>(TO_CLIENT_QUEUE);
    let reader = tokio::spawn(async move {
        let mut buffer = vec![0u8; MAX_SERVER_MESSAGE];
        loop {
            match from_host.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let chunk = Bytes::copy_from_slice(buffer.get(..n).unwrap_or_default());
                    if to_client_tx.send(chunk).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    let (to_host, mut to_host_rx) = mpsc::channel::<Bytes>(TO_HOST_QUEUE);
    let writer = tokio::spawn(async move {
        while let Some(chunk) = to_host_rx.recv().await {
            if to_host_stream.write_all(&chunk).await.is_err() {
                break;
            }
        }
    });
    let end = relay_loop(app, relay, socket, registration, &mut to_client, &to_host).await;
    reader.abort();
    writer.abort();
    end
}

async fn relay_loop(
    app: &App,
    relay: &SshRelay,
    socket: &mut WebSocket,
    registration: &RelayRegistration,
    to_client: &mut mpsc::Receiver<Bytes>,
    to_host: &mpsc::Sender<Bytes>,
) -> End {
    let every = app.event_timings.ping_interval;
    let mut ticker = interval_at(Instant::now() + every, every);
    let mut awaiting_pong = false;
    let mut last = Instant::now();
    // A client message the host has not taken yet; no more are read until it has.
    let mut pending: Option<Bytes> = None;
    loop {
        tokio::select! {
            reason = registration.close.wait() => return closed(reason),
            () = sleep_until(last + relay.timings.idle) => return End::Close(close::IDLE),
            chunk = to_client.recv() => match chunk {
                Some(chunk) => {
                    last = Instant::now();
                    if !send(app, socket, Message::Binary(chunk)).await {
                        return End::Gone;
                    }
                }
                // The host ended the connection and everything it sent is out.
                None => return End::Close(close::NORMAL),
            },
            permit = to_host.reserve(), if pending.is_some() => match permit {
                Ok(permit) => {
                    if let Some(chunk) = pending.take() {
                        permit.send(chunk);
                    }
                }
                // The host stopped taking data: send what it said, then end.
                Err(_) => {
                    while let Ok(chunk) = to_client.try_recv() {
                        if !send(app, socket, Message::Binary(chunk)).await {
                            return End::Gone;
                        }
                    }
                    return End::Close(close::NORMAL);
                }
            },
            _ = ticker.tick() => {
                // No pong since the last ping: the peer is gone.
                if awaiting_pong {
                    return End::Gone;
                }
                awaiting_pong = true;
                if !send(app, socket, Message::Ping(Default::default())).await {
                    return End::Gone;
                }
            }
            incoming = socket.recv(), if pending.is_none() => match incoming {
                None | Some(Err(_)) | Some(Ok(Message::Close(_))) => return End::Gone,
                Some(Ok(Message::Pong(_))) => awaiting_pong = false,
                Some(Ok(Message::Ping(_))) => {}
                Some(Ok(Message::Binary(data))) if data.len() > MAX_CLIENT_MESSAGE => {
                    return End::Close(close::TOO_BIG);
                }
                Some(Ok(Message::Binary(data))) => {
                    last = Instant::now();
                    if !data.is_empty() {
                        pending = Some(data);
                    }
                }
                Some(Ok(Message::Text(text))) if text.len() > MAX_TEXT => {
                    return End::Close(close::TOO_BIG);
                }
                Some(Ok(Message::Text(_))) => return End::Close(close::INVALID_MESSAGE),
            },
        }
    }
}
