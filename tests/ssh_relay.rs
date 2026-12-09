//! `GET /v1/ssh` over a real TCP listener, with local TCP servers standing in
//! for SSH hosts (loopback targets are allowed only with `dev_mode`).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::collections::HashMap;
use std::future::Future;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::{HeaderValue, StatusCode};
use futures_util::{SinkExt, StreamExt};
use keeman_server::app::router;
use keeman_server::events::socket::Timings;
use keeman_server::favicon::resolve::{Lookup, LookupResult};
use keeman_server::ssh::own::Fixed;
use keeman_server::ssh::{SshRelay, Timings as RelayTimings};
use serde_json::{Value, json};
use support::{Account, Req, TestApp, config_in};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

const DEV_ORIGIN: &str = "http://localhost:5173";
/// A local installation as in the end-to-end tests: localhost origins,
/// `dev_mode` and the relay on.
const DEV: &str = "[server]\nallowed_origins = [\"http://localhost:5173\"]\n\
                   [webauthn]\nrp_id = \"localhost\"\nrp_origins = [\"http://localhost:5173\"]\n\
                   [security]\ndev_mode = true\n[features]\nssh_relay = true\n";

const EVENTS: Timings = Timings {
    auth_timeout: Duration::from_millis(300),
    ping_interval: Duration::from_secs(2),
    revalidate_interval: Duration::from_secs(3600),
    send_timeout: Duration::from_millis(500),
};

const RELAY: RelayTimings = RelayTimings {
    connect_message: Duration::from_millis(400),
    dial: Duration::from_millis(500),
    identification: Duration::from_millis(400),
    idle: Duration::from_secs(5),
};

const IDENTIFICATION: &[u8] = b"SSH-2.0-OpenSSH_9.9\r\n";

/// Names for the relay's resolver.
struct Table(HashMap<String, Vec<IpAddr>>);

impl Lookup for Table {
    fn lookup(&self, host: String) -> Pin<Box<dyn Future<Output = LookupResult> + Send>> {
        let found = self.0.get(&host).cloned();
        Box::pin(async move {
            let ips = found.ok_or("no such name")?;
            Ok(ips.into_iter().map(|ip| SocketAddr::new(ip, 0)).collect())
        })
    }
}

fn table(names: &[(&str, &[&str])]) -> Arc<Table> {
    Arc::new(Table(
        names
            .iter()
            .map(|(name, ips)| {
                (
                    name.to_string(),
                    ips.iter().map(|ip| ip.parse().unwrap()).collect(),
                )
            })
            .collect(),
    ))
}

async fn serve(extra: &str) -> (TestApp, SocketAddr) {
    serve_with(extra, &[], RELAY).await
}

async fn serve_with(
    extra: &str,
    names: &[(&str, &[&str])],
    timings: RelayTimings,
) -> (TestApp, SocketAddr) {
    let dir = tempfile::tempdir().unwrap();
    let config = config_in(dir.path(), extra);
    let relay = config
        .features
        .ssh_relay
        .then(|| SshRelay::with(&config, table(names), Box::new(Fixed(vec![])), timings).unwrap());
    let t = TestApp::with_relay(config, dir, EVENTS, None, relay).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = router(t.app.clone()).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (t, addr)
}

async fn open(addr: SocketAddr, origin: Option<&str>) -> Result<Ws, WsError> {
    let mut request = format!("ws://{addr}/v1/ssh").into_client_request().unwrap();
    if let Some(origin) = origin {
        request
            .headers_mut()
            .insert("origin", HeaderValue::from_str(origin).unwrap());
    }
    tokio_tungstenite::connect_async(request)
        .await
        .map(|(ws, _)| ws)
}

/// The next data or control-free message.
async fn next(ws: &mut Ws) -> Message {
    loop {
        let message = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("a message in time")
            .expect("open stream")
            .expect("no error");
        match message {
            Message::Ping(_) | Message::Pong(_) => {}
            other => return other,
        }
    }
}

async fn next_text(ws: &mut Ws) -> Value {
    match next(ws).await {
        Message::Text(text) => serde_json::from_str(text.as_str()).unwrap(),
        other => panic!("unexpected {other:?}"),
    }
}

/// Code and reason of the close frame the server sends next.
async fn closed(ws: &mut Ws) -> (u16, String) {
    loop {
        let message = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("a close in time");
        match message {
            Some(Ok(Message::Close(Some(CloseFrame { code, reason })))) => {
                return (u16::from(code), reason.to_string());
            }
            Some(Ok(Message::Close(None))) | None => return (1005, String::new()),
            Some(Ok(_)) => {}
            Some(Err(error)) => panic!("{error}"),
        }
    }
}

async fn ready(addr: SocketAddr, account: &Account) -> Ws {
    let mut ws = open(addr, Some(DEV_ORIGIN)).await.unwrap();
    let auth = json!({ "type": "auth", "access_token": account.access_token });
    ws.send(Message::text(auth.to_string())).await.unwrap();
    assert_eq!(next_text(&mut ws).await, json!({ "type": "ready" }));
    ws
}

async fn connect(ws: &mut Ws, host: &str, port: u16) {
    let message = json!({ "type": "connect", "host": host, "port": port });
    ws.send(Message::text(message.to_string())).await.unwrap();
}

/// Everything binary until `len` bytes have arrived; also checks the size
/// of each message.
async fn read_binary(ws: &mut Ws, len: usize) -> Vec<u8> {
    let mut data = Vec::new();
    while data.len() < len {
        match next(ws).await {
            Message::Binary(chunk) => {
                assert!(chunk.len() <= 32 * 1024, "message of {} bytes", chunk.len());
                data.extend_from_slice(&chunk);
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    data
}

/// A host that accepts one connection and runs `script` on it.
async fn host<F, Fut>(script: F) -> u16
where
    F: FnOnce(TcpStream) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        script(stream).await;
    });
    port
}

/// A port where nothing listens.
async fn closed_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap().port()
}

/// An SSH host that echoes what it gets, after `before` (lines before the
/// identification); it records whether anything arrived before it identified.
async fn echo_host(before: &'static [u8], early: Arc<Mutex<Option<bool>>>) -> u16 {
    host(move |mut stream| async move {
        let mut buffer = [0u8; 4096];
        // Nothing may come from the client before the identification.
        let quiet = tokio::time::timeout(Duration::from_millis(150), stream.read(&mut buffer))
            .await
            .is_err();
        *early.lock().unwrap() = Some(!quiet);
        stream.write_all(before).await.unwrap();
        stream.write_all(IDENTIFICATION).await.unwrap();
        loop {
            match stream.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(n) => stream.write_all(&buffer[..n]).await.unwrap(),
            }
        }
    })
    .await
}

#[tokio::test]
async fn off_by_default() {
    let (_t, addr) = serve("").await;
    match open(addr, Some(support::ORIGIN)).await {
        Err(WsError::Http(response)) => assert_eq!(response.status(), 404),
        other => panic!("expected 404, got {:?}", other.map(|_| ())),
    }
    let t = TestApp::new().await;
    let response = t.call(Req::get("/v1/ssh").without_client()).await;
    assert_eq!(response.status, StatusCode::NOT_FOUND);
    assert_eq!(response.code(), "feature_disabled");
    let response = t.call(Req::get("/v1/config")).await;
    assert_eq!(response.json()["features"]["ssh_relay"], false);
}

#[tokio::test]
async fn checks_before_the_upgrade() {
    let (t, addr) = serve(&format!("{DEV}[rate_limits]\nssh_per_ip_per_min = 3\n")).await;
    let response = t.call(Req::get("/v1/config")).await;
    assert_eq!(response.json()["features"]["ssh_relay"], true);
    // A plain request is no upgrade; the origin comes first.
    let response = t.call(Req::get("/v1/ssh").without_client()).await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert_eq!(response.field_error().0, "Upgrade");
    let response = t
        .call(
            Req::get("/v1/ssh")
                .without_client()
                .origin("https://evil.example"),
        )
        .await;
    assert_eq!(response.status, StatusCode::FORBIDDEN);
    for origin in ["https://evil.example", "null"] {
        match open(addr, Some(origin)).await {
            Err(WsError::Http(response)) => assert_eq!(response.status(), 403, "{origin}"),
            other => panic!("expected 403, got {:?}", other.map(|_| ())),
        }
    }
    // The upgrade has its own limit per IP.
    for _ in 0..3 {
        open(addr, Some(DEV_ORIGIN)).await.unwrap();
    }
    match open(addr, Some(DEV_ORIGIN)).await {
        Err(WsError::Http(response)) => assert_eq!(response.status(), 429),
        other => panic!("expected 429, got {:?}", other.map(|_| ())),
    }
}

#[tokio::test]
async fn authentication_rules() {
    let (t, addr) = serve(DEV).await;
    let alice = t.register("alice@example.com").await;
    // No message in time.
    let mut ws = open(addr, Some(DEV_ORIGIN)).await.unwrap();
    assert_eq!(closed(&mut ws).await.0, 4408);
    // A wrong token, another message, invalid JSON.
    for text in [
        json!({ "type": "auth", "access_token": "x".repeat(43) }).to_string(),
        json!({ "type": "connect", "host": "a", "port": 22 }).to_string(),
        "{".to_string(),
    ] {
        let mut ws = open(addr, Some(DEV_ORIGIN)).await.unwrap();
        ws.send(Message::text(text.clone())).await.unwrap();
        assert_eq!(closed(&mut ws).await.0, 4401, "{text}");
    }
    // Bytes before `connected` are not allowed, not even first.
    let mut ws = open(addr, Some(DEV_ORIGIN)).await.unwrap();
    ws.send(Message::binary(b"SSH-2.0-client\r\n".to_vec()))
        .await
        .unwrap();
    assert_eq!(closed(&mut ws).await, (4400, "invalid_message".to_string()));
    ready(addr, &alice).await;
}

#[tokio::test]
async fn the_connect_message_is_strict() {
    let (t, addr) = serve(DEV).await;
    let alice = t.register("alice@example.com").await;
    for message in [
        json!({ "type": "connect", "host": "", "port": 22 }),
        json!({ "type": "connect", "host": "[::1]", "port": 22 }),
        json!({ "type": "connect", "host": "user@127.0.0.1", "port": 22 }),
        json!({ "type": "connect", "host": "bücher.example", "port": 22 }),
        json!({ "type": "connect", "host": "a".repeat(254), "port": 22 }),
        json!({ "type": "connect", "host": "127.0.0.1", "port": 0 }),
        json!({ "type": "connect", "host": "127.0.0.1", "port": 65536 }),
        json!({ "type": "connect", "host": "127.0.0.1", "port": "22" }),
        json!({ "type": "connect", "host": "127.0.0.1", "port": 22.5 }),
        json!({ "type": "connect", "host": "127.0.0.1" }),
        json!({ "type": "connect", "host": "127.0.0.1", "port": 22, "user": "root" }),
        json!({ "type": "open", "host": "127.0.0.1", "port": 22 }),
        json!({ "type": "auth", "access_token": alice.access_token }),
    ] {
        let mut ws = ready(addr, &alice).await;
        ws.send(Message::text(message.to_string())).await.unwrap();
        assert_eq!(
            closed(&mut ws).await,
            (4400, "invalid_message".to_string()),
            "{message}"
        );
    }
    // Binary instead of `connect`, a text over 4 KiB, nothing in time.
    let mut ws = ready(addr, &alice).await;
    ws.send(Message::binary(vec![1, 2, 3])).await.unwrap();
    assert_eq!(closed(&mut ws).await.0, 4400);
    let mut ws = ready(addr, &alice).await;
    ws.send(Message::text("x".repeat(4097))).await.unwrap();
    assert_eq!(closed(&mut ws).await.0, 1009);
    let mut ws = ready(addr, &alice).await;
    assert_eq!(closed(&mut ws).await.0, 4408);
}

#[tokio::test]
async fn blocked_targets_and_unknown_names() {
    // Without dev_mode no loopback; names are checked after resolving.
    let (t, addr) = serve_with(
        "[features]\nssh_relay = true\nssh_relay_deny = [\"8.8.4.0/24\"]\n\
         [rate_limits]\nssh_connect_per_account_per_min = 100\n",
        &[
            ("inside.test", &["8.8.8.8", "10.0.0.7"]),
            ("loop.test", &["127.0.0.1"]),
            ("denied.test", &["8.8.4.4"]),
        ],
        RELAY,
    )
    .await;
    let alice = t.register("alice@example.com").await;
    let ready = |account: &Account| {
        let token = account.access_token.clone();
        async move {
            let mut ws = open(addr, Some(support::ORIGIN)).await.unwrap();
            let auth = json!({ "type": "auth", "access_token": token });
            ws.send(Message::text(auth.to_string())).await.unwrap();
            assert_eq!(next_text(&mut ws).await, json!({ "type": "ready" }));
            ws
        }
    };
    for host in [
        "127.0.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "10.0.0.1",
        "169.254.169.254",
        "192.168.1.1",
        "fd00::1",
        "64:ff9b::a00:1",
        "8.8.4.4",
    ] {
        let mut ws = ready(&alice).await;
        connect(&mut ws, host, 22).await;
        assert_eq!(
            closed(&mut ws).await,
            (4403, "target_not_allowed".to_string()),
            "{host}"
        );
    }
    for host in [
        "inside.test",
        "loop.test",
        "denied.test",
        "missing.test",
        "localhost",
    ] {
        let mut ws = ready(&alice).await;
        connect(&mut ws, host, 22).await;
        assert_eq!(
            closed(&mut ws).await,
            (4404, "target_unknown".to_string()),
            "{host}"
        );
    }
}

#[tokio::test]
async fn forwards_only_after_the_identification() {
    let (t, addr) = serve(DEV).await;
    let alice = t.register("alice@example.com").await;
    let early = Arc::new(Mutex::new(None));
    let port = echo_host(b"Welcome\r\nAuthorised use only\r\n", early.clone()).await;
    let mut ws = ready(addr, &alice).await;
    connect(&mut ws, "127.0.0.1", port).await;
    assert_eq!(next_text(&mut ws).await, json!({ "type": "connected" }));
    assert_eq!(
        *early.lock().unwrap(),
        Some(false),
        "nothing before the identification"
    );
    // The lines before and the identification come first, unchanged.
    let head = b"Welcome\r\nAuthorised use only\r\nSSH-2.0-OpenSSH_9.9\r\n";
    assert_eq!(read_binary(&mut ws, head.len()).await, head);
    // Then bytes in both directions, also large ones in messages of 32 KiB.
    ws.send(Message::binary(b"SSH-2.0-KeeMan\r\n".to_vec()))
        .await
        .unwrap();
    assert_eq!(read_binary(&mut ws, 16).await, b"SSH-2.0-KeeMan\r\n");
    let big: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
    for _ in 0..4 {
        ws.send(Message::binary(big.clone())).await.unwrap();
        assert_eq!(read_binary(&mut ws, big.len()).await, big);
    }
    assert_eq!(t.app.hub.relays(&alice.user_id), 1);
    // A text message now is not allowed.
    ws.send(Message::text("{}")).await.unwrap();
    assert_eq!(closed(&mut ws).await.0, 4400);
}

#[tokio::test]
async fn the_ipv6_loopback_works_in_dev_mode_too() {
    let Ok(listener) = TcpListener::bind("[::1]:0").await else {
        return; // No IPv6 on this machine.
    };
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        stream.write_all(IDENTIFICATION).await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
    });
    let (t, addr) = serve(DEV).await;
    let alice = t.register("alice@example.com").await;
    let mut ws = ready(addr, &alice).await;
    connect(&mut ws, "::1", port).await;
    assert_eq!(next_text(&mut ws).await, json!({ "type": "connected" }));
}

#[tokio::test]
async fn names_resolve_to_checked_addresses() {
    let (t, addr) = serve_with(DEV, &[("box.test", &["127.0.0.1"])], RELAY).await;
    let alice = t.register("alice@example.com").await;
    let early = Arc::new(Mutex::new(None));
    let port = echo_host(b"", early).await;
    let mut ws = ready(addr, &alice).await;
    connect(&mut ws, "box.test", port).await;
    assert_eq!(next_text(&mut ws).await, json!({ "type": "connected" }));
    assert_eq!(
        read_binary(&mut ws, IDENTIFICATION.len()).await,
        IDENTIFICATION
    );
}

#[tokio::test]
async fn hosts_that_are_no_ssh_servers() {
    let (t, addr) = serve(&format!(
        "{DEV}[rate_limits]\nssh_connect_per_account_per_min = 100\n"
    ))
    .await;
    let alice = t.register("alice@example.com").await;
    let cases: Vec<(u16, (u16, &str))> = vec![
        // Nothing listens.
        (closed_port().await, (4502, "target_refused")),
        // Closes before identifying itself.
        (
            host(|mut s| async move {
                s.write_all(b"Welcome\r\n").await.unwrap();
            })
            .await,
            (4502, "target_refused"),
        ),
        // Says nothing.
        (
            host(|s| async move {
                tokio::time::sleep(Duration::from_secs(2)).await;
                drop(s);
            })
            .await,
            (4504, "target_timeout"),
        ),
        // SSH 1 only.
        (
            host(|mut s| async move {
                let _ = s.write_all(b"SSH-1.5-Old\r\n").await;
                tokio::time::sleep(Duration::from_secs(2)).await;
            })
            .await,
            (4505, "not_ssh"),
        ),
        // Another protocol with more than 8 KiB.
        (
            host(|mut s| async move {
                let _ = s.write_all(&b"HTTP/1.1 200 OK\r\n".repeat(600)).await;
                tokio::time::sleep(Duration::from_secs(2)).await;
            })
            .await,
            (4505, "not_ssh"),
        ),
    ];
    for (port, (code, reason)) in cases {
        let mut ws = ready(addr, &alice).await;
        connect(&mut ws, "127.0.0.1", port).await;
        assert_eq!(
            closed(&mut ws).await,
            (code, reason.to_string()),
            "{reason}"
        );
    }
}

#[tokio::test]
async fn bytes_before_connected_close_the_connection() {
    let (t, addr) = serve(DEV).await;
    let alice = t.register("alice@example.com").await;
    let received = Arc::new(Mutex::new(Vec::new()));
    let seen = received.clone();
    let port = host(move |mut s| async move {
        let mut buffer = [0u8; 64];
        // Identifies itself late and records anything that arrives.
        if let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_millis(300), s.read(&mut buffer)).await
        {
            seen.lock().unwrap().extend_from_slice(&buffer[..n]);
        }
        let _ = s.write_all(IDENTIFICATION).await;
    })
    .await;
    let mut ws = ready(addr, &alice).await;
    connect(&mut ws, "127.0.0.1", port).await;
    ws.send(Message::binary(b"too early".to_vec()))
        .await
        .unwrap();
    assert_eq!(closed(&mut ws).await.0, 4400);
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(received.lock().unwrap().is_empty());
}

#[tokio::test]
async fn the_end_of_the_host_flushes_and_closes_normally() {
    let (t, addr) = serve(DEV).await;
    let alice = t.register("alice@example.com").await;
    let port = host(|mut s| async move {
        s.write_all(IDENTIFICATION).await.unwrap();
        s.write_all(&vec![b'z'; 100_000]).await.unwrap();
        s.write_all(b"bye").await.unwrap();
    })
    .await;
    let mut ws = ready(addr, &alice).await;
    connect(&mut ws, "127.0.0.1", port).await;
    assert_eq!(next_text(&mut ws).await, json!({ "type": "connected" }));
    let data = read_binary(&mut ws, IDENTIFICATION.len() + 100_003).await;
    assert!(data.ends_with(b"bye"));
    assert_eq!(closed(&mut ws).await.0, 1000);
    // The slot is free again.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(t.app.hub.relays(&alice.user_id), 0);
}

#[tokio::test]
async fn closing_the_client_ends_the_tcp_connection() {
    let (t, addr) = serve(DEV).await;
    let alice = t.register("alice@example.com").await;
    let (ended_tx, ended_rx) = tokio::sync::oneshot::channel();
    let port = host(move |mut s| async move {
        s.write_all(IDENTIFICATION).await.unwrap();
        let mut buffer = [0u8; 64];
        let end = loop {
            match s.read(&mut buffer).await {
                Ok(0) | Err(_) => break true,
                Ok(_) => {}
            }
        };
        let _ = ended_tx.send(end);
    })
    .await;
    let mut ws = ready(addr, &alice).await;
    connect(&mut ws, "127.0.0.1", port).await;
    assert_eq!(next_text(&mut ws).await, json!({ "type": "connected" }));
    ws.close(None).await.unwrap();
    let ended = tokio::time::timeout(Duration::from_secs(5), ended_rx).await;
    assert!(ended.unwrap().unwrap());
}

#[tokio::test]
async fn limits_of_an_account() {
    let (t, addr) = serve(&format!(
        "{DEV}[limits]\nssh_connections_per_account = 2\n\
         [rate_limits]\nssh_connect_per_account_per_min = 3\n"
    ))
    .await;
    let alice = t.register("alice@example.com").await;
    let bob = t.register("bob@example.com").await;
    // Two connections; a third closes after `auth`.
    let first = ready(addr, &alice).await;
    let _second = ready(addr, &alice).await;
    let mut ws = open(addr, Some(DEV_ORIGIN)).await.unwrap();
    let auth = json!({ "type": "auth", "access_token": alice.access_token });
    ws.send(Message::text(auth.to_string())).await.unwrap();
    assert_eq!(closed(&mut ws).await.0, 4429);
    // Another account has its own.
    ready(addr, &bob).await;
    drop(first);
    tokio::time::sleep(Duration::from_millis(100)).await;
    // Three `connect` per minute, whatever their outcome.
    for _ in 0..3 {
        let mut ws = ready(addr, &alice).await;
        connect(&mut ws, "127.0.0.1", closed_port().await).await;
        assert_eq!(closed(&mut ws).await.0, 4502);
    }
    let mut ws = ready(addr, &alice).await;
    connect(&mut ws, "127.0.0.1", closed_port().await).await;
    assert_eq!(closed(&mut ws).await.0, 4429);
    // An invalid one does not count.
    let mut ws = ready(addr, &bob).await;
    ws.send(Message::text(json!({ "type": "connect" }).to_string()))
        .await
        .unwrap();
    assert_eq!(closed(&mut ws).await.0, 4400);
    t.advance(time::Duration::seconds(20));
    let mut ws = ready(addr, &alice).await;
    connect(&mut ws, "127.0.0.1", closed_port().await).await;
    assert_eq!(closed(&mut ws).await.0, 4502);
}

#[tokio::test]
async fn messages_over_64_kib_are_too_big() {
    let (t, addr) = serve(DEV).await;
    let alice = t.register("alice@example.com").await;
    let early = Arc::new(Mutex::new(None));
    let port = echo_host(b"", early).await;
    let mut ws = ready(addr, &alice).await;
    connect(&mut ws, "127.0.0.1", port).await;
    assert_eq!(next_text(&mut ws).await, json!({ "type": "connected" }));
    ws.send(Message::binary(vec![0u8; 64 * 1024 + 1]))
        .await
        .unwrap();
    assert_eq!(closed(&mut ws).await.0, 1009);
}

#[tokio::test]
async fn idle_connections_end() {
    let (t, addr) = serve_with(
        DEV,
        &[],
        RelayTimings {
            idle: Duration::from_millis(300),
            ..RELAY
        },
    )
    .await;
    let alice = t.register("alice@example.com").await;
    let port = host(|mut s| async move {
        s.write_all(IDENTIFICATION).await.unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
    })
    .await;
    let mut ws = ready(addr, &alice).await;
    connect(&mut ws, "127.0.0.1", port).await;
    assert_eq!(next_text(&mut ws).await, json!({ "type": "connected" }));
    let started = std::time::Instant::now();
    assert_eq!(closed(&mut ws).await.0, 4410);
    assert!(started.elapsed() >= Duration::from_millis(250));
}

#[tokio::test]
async fn revocation_and_shutdown_close_the_relay() {
    let (t, addr) = serve(DEV).await;
    let alice = t.register("alice@example.com").await;
    let other = t.login(&alice).await;
    let early = Arc::new(Mutex::new(None));
    let port = echo_host(b"", early).await;
    let mut ws = ready(addr, &other).await;
    connect(&mut ws, "127.0.0.1", port).await;
    assert_eq!(next_text(&mut ws).await, json!({ "type": "connected" }));
    let response = t
        .call(Req::post("/v1/auth/logout").token(&other.access_token))
        .await;
    assert_eq!(response.status, StatusCode::NO_CONTENT);
    assert_eq!(closed(&mut ws).await.0, 4401);
    // While waiting for `connect` too, and at shutdown.
    let mut waiting = ready(addr, &alice).await;
    let revalidated = keeman_server::events::socket::revalidate(&t.app)
        .await
        .unwrap();
    assert_eq!(revalidated, 0);
    t.app.hub.shutdown();
    assert_eq!(closed(&mut waiting).await.0, 1001);
}

#[tokio::test]
async fn revalidation_closes_relays_of_disabled_accounts() {
    let (t, addr) = serve(DEV).await;
    let alice = t.register("alice@example.com").await;
    let mut ws = ready(addr, &alice).await;
    t.sql(&format!(
        "UPDATE users SET disabled = 1 WHERE id = '{}'",
        alice.user_id
    ))
    .await;
    let closed_count = keeman_server::events::socket::revalidate(&t.app)
        .await
        .unwrap();
    assert_eq!(closed_count, 1);
    assert_eq!(closed(&mut ws).await.0, 4401);
}

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn logs_hold_no_targets() {
    use keeman_server::config::LogLevel;
    use tracing_subscriber::layer::SubscriberExt;

    let captured = Captured::default();
    let writer = captured.clone();
    // The same filter as the server, with everything at its most verbose.
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish()
        .with(keeman_server::logging::targets(LogLevel::Trace));
    let _guard = tracing::subscriber::set_default(subscriber);

    let (t, addr) = serve_with(
        &format!("{DEV}[rate_limits]\nssh_connect_per_account_per_min = 100\n"),
        &[
            ("secret-box.test", &["127.0.0.1"]),
            ("hidden-inside.test", &["10.9.8.7"]),
        ],
        RELAY,
    )
    .await;
    let alice = t.register("alice@example.com").await;
    let early = Arc::new(Mutex::new(None));
    let port = echo_host(b"", early).await;
    let mut ws = ready(addr, &alice).await;
    connect(&mut ws, "secret-box.test", port).await;
    assert_eq!(next_text(&mut ws).await, json!({ "type": "connected" }));
    ws.send(Message::binary(b"secret-content".to_vec()))
        .await
        .unwrap();
    read_binary(&mut ws, IDENTIFICATION.len() + 14).await;
    ws.close(None).await.unwrap();
    for host in ["hidden-inside.test", "172.16.99.1"] {
        let mut ws = ready(addr, &alice).await;
        connect(&mut ws, host, 2222).await;
        closed(&mut ws).await;
    }
    let refused = closed_port().await;
    let mut ws = ready(addr, &alice).await;
    connect(&mut ws, "127.0.0.1", refused).await;
    assert_eq!(closed(&mut ws).await.0, 4502);
    tokio::time::sleep(Duration::from_millis(100)).await;

    let logs = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
    assert!(logs.contains("\"path\":\"/v1/ssh\""), "{logs}");
    for value in [
        "secret-box.test".to_string(),
        "hidden-inside.test".to_string(),
        "10.9.8.7".to_string(),
        "172.16.99.1".to_string(),
        "secret-content".to_string(),
        format!(":{port}"),
        format!(":{refused}"),
        ":2222".to_string(),
    ] {
        assert!(!logs.contains(&value), "{value} in {logs}");
    }
}
