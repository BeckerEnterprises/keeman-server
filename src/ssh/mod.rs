//! SSH relay: forwards the bytes of an SSH connection between the client in
//! the browser and a host on the internet. The SSH encryption runs between
//! the two; the server sees neither password nor content. Targets are
//! checked like those of the favicon proxy, the host's own addresses and an
//! operator deny list are blocked too, and nothing from the client goes out
//! before the host has identified itself as an SSH server. Host, port and
//! addresses are never logged.

pub mod banner;
pub mod host;
pub mod own;
pub mod socket;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use ipnet::IpNet;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::{Instant, timeout_at};

use self::banner::Scan;
use self::host::Host;
use self::own::{OwnAddresses, Source};
use crate::config::Config;
use crate::favicon::policy;
use crate::favicon::resolve::{Lookup, SystemLookup};

/// Timings of the relay; shorter in tests.
#[derive(Debug, Clone, Copy)]
pub struct Timings {
    /// From `ready` to the `connect` message.
    pub connect_message: Duration,
    /// Name resolution and TCP connection together.
    pub dial: Duration,
    /// From the connection to the host's identification.
    pub identification: Duration,
    /// Without bytes in either direction.
    pub idle: Duration,
}

impl Timings {
    pub fn from_config(config: &Config) -> Self {
        Self {
            connect_message: Duration::from_secs(30),
            dial: Duration::from_secs(5),
            identification: Duration::from_secs(5),
            idle: Duration::from_secs(u64::from(config.limits.ssh_idle_minutes) * 60),
        }
    }
}

/// Why no connection came about; each has its close code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialError {
    /// `4403`: the host is an IP address that is blocked.
    NotAllowed,
    /// `4404`: the name does not resolve, or an address is blocked.
    Unknown,
    /// `4502`: refused, or ended before the identification.
    Refused,
    /// `4504`: no connection or no identification in time.
    Timeout,
    /// `4505`: no valid SSH identification within 8 KiB.
    NotSsh,
}

/// A connection to an SSH server and what it sent so far.
pub struct Dialed {
    pub stream: TcpStream,
    pub head: Vec<u8>,
}

pub struct SshRelay {
    lookup: Arc<dyn Lookup>,
    deny: Vec<IpNet>,
    /// Loopback targets, with `dev_mode` only (end-to-end tests).
    loopback: bool,
    own: OwnAddresses,
    pub timings: Timings,
}

impl SshRelay {
    /// The production relay: system DNS and the interfaces of this host.
    pub fn new(config: &Config) -> Result<Self, String> {
        Self::with(
            config,
            Arc::new(SystemLookup::new()?),
            Box::new(own::System),
            Timings::from_config(config),
        )
    }

    /// A relay with another resolver, own addresses and timings (tests).
    pub fn with(
        config: &Config,
        lookup: Arc<dyn Lookup>,
        own: Box<dyn Source>,
        timings: Timings,
    ) -> Result<Self, String> {
        Ok(Self {
            lookup,
            deny: config.ssh_relay_deny().map_err(|e| e.0)?,
            loopback: config.security.dev_mode,
            own: OwnAddresses::new(own),
            timings,
        })
    }

    fn loopback_allowed(&self, ip: IpAddr) -> bool {
        self.loopback && ip.to_canonical().is_loopback()
    }

    /// Whether the relay may connect to `ip`.
    pub fn allows(&self, ip: IpAddr) -> bool {
        let canonical = ip.to_canonical();
        if self
            .deny
            .iter()
            .any(|net| net.contains(&ip) || net.contains(&canonical))
        {
            return false;
        }
        if self.loopback_allowed(ip) {
            return true;
        }
        !policy::is_blocked(ip) && !self.own.contains(ip)
    }

    /// Checks the target, connects and waits for the host's identification.
    pub async fn dial(&self, host: &Host, port: u16) -> Result<Dialed, DialError> {
        let deadline = Instant::now() + self.timings.dial;
        let (addresses, blocked) = match host {
            Host::Ip(ip) => {
                if !self.allows(*ip) {
                    return Err(DialError::NotAllowed);
                }
                (vec![*ip], DialError::NotAllowed)
            }
            Host::Name(name) => {
                let found = timeout_at(deadline, self.lookup.lookup(name.clone()))
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .unwrap_or_default();
                let ips: Vec<IpAddr> = found.iter().map(SocketAddr::ip).collect();
                if ips.is_empty() || ips.iter().any(|ip| !self.allows(*ip)) {
                    return Err(DialError::Unknown);
                }
                (ips, DialError::Unknown)
            }
        };
        let mut stream = timeout_at(deadline, connect_any(&addresses, port))
            .await
            .map_err(|_| DialError::Timeout)?
            .map_err(|_| DialError::Refused)?;
        // Belt and braces for the own addresses: a connection to this host
        // gets the target address as its source address.
        let (local, peer) = match (stream.local_addr(), stream.peer_addr()) {
            (Ok(local), Ok(peer)) => (local.ip(), peer.ip()),
            _ => return Err(DialError::Refused),
        };
        if local.to_canonical() == peer.to_canonical() && !self.loopback_allowed(peer) {
            return Err(blocked);
        }
        let _ = stream.set_nodelay(true);
        let deadline = Instant::now() + self.timings.identification;
        let head = timeout_at(deadline, identification(&mut stream))
            .await
            .map_err(|_| DialError::Timeout)??;
        Ok(Dialed { stream, head })
    }
}

/// Connects to the addresses in turn; the error of the last one if none works.
async fn connect_any(addresses: &[IpAddr], port: u16) -> std::io::Result<TcpStream> {
    let mut last = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
    for &ip in addresses {
        let socket = match ip {
            IpAddr::V4(_) => TcpSocket::new_v4(),
            IpAddr::V6(_) => TcpSocket::new_v6(),
        }?;
        socket.set_keepalive(true)?;
        match socket.connect(SocketAddr::new(ip, port)).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last = error,
        }
    }
    Err(last)
}

/// Reads until the identification; sends nothing to the host meanwhile.
async fn identification(stream: &mut TcpStream) -> Result<Vec<u8>, DialError> {
    let mut buffer = vec![0u8; banner::LIMIT];
    let mut len = 0;
    loop {
        match banner::scan(buffer.get(..len).unwrap_or_default()) {
            Scan::Found => {
                buffer.truncate(len);
                return Ok(buffer);
            }
            Scan::NotSsh => return Err(DialError::NotSsh),
            Scan::More => {}
        }
        let free = buffer.get_mut(len..).unwrap_or_default();
        match stream.read(free).await {
            Ok(0) | Err(_) => return Err(DialError::Refused),
            Ok(n) => len += n,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::favicon::resolve::LookupResult;
    use std::collections::HashMap;
    use std::future::Future;
    use std::pin::Pin;

    struct Table(HashMap<String, Vec<IpAddr>>);

    impl Lookup for Table {
        fn lookup(&self, host: String) -> Pin<Box<dyn Future<Output = LookupResult> + Send>> {
            let found = self.0.get(&host).cloned();
            Box::pin(async move {
                let ips = found.ok_or("unknown")?;
                Ok(ips.into_iter().map(|ip| SocketAddr::new(ip, 0)).collect())
            })
        }
    }

    fn config(extra: &str) -> Config {
        let text = format!(
            "[server]\npublic_api_url = \"https://api.example.org\"\n\
             allowed_origins = [\"http://localhost:5173\"]\n\
             [storage]\ndata_dir = \"/nonexistent\"\n\
             [webauthn]\nrp_id = \"localhost\"\nrp_origins = [\"http://localhost:5173\"]\n{extra}"
        );
        let config: Config = toml::from_str(&text).unwrap();
        config.validate().unwrap();
        config
    }

    fn relay(extra: &str, names: &[(&str, &[&str])], own: &[&str]) -> SshRelay {
        let table = names
            .iter()
            .map(|(name, ips)| {
                (
                    name.to_string(),
                    ips.iter().map(|ip| ip.parse().unwrap()).collect(),
                )
            })
            .collect();
        let own = own.iter().map(|ip| ip.parse().unwrap()).collect();
        let config = config(extra);
        SshRelay::with(
            &config,
            Arc::new(Table(table)),
            Box::new(own::Fixed(own)),
            Timings {
                connect_message: Duration::from_secs(1),
                dial: Duration::from_millis(500),
                identification: Duration::from_millis(300),
                idle: Duration::from_secs(1),
            },
        )
        .unwrap()
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn blocks_the_fixed_ranges_deny_list_and_own_addresses() {
        let r = relay(
            "[features]\nssh_relay = true\nssh_relay_deny = [\"198.51.0.0/16\", \"2a00:1::/32\", \"8.8.4.4\"]\n",
            &[],
            &["203.0.114.7", "2a01::7"],
        );
        for (address, allowed) in [
            ("8.8.8.8", true),
            ("2606:4700:4700::1111", true),
            ("127.0.0.1", false),
            ("::1", false),
            ("::ffff:127.0.0.1", false),
            ("10.1.2.3", false),
            ("169.254.169.254", false),
            ("64:ff9b::a00:1", false),
            ("fd00::1", false),
            ("198.51.7.1", false),
            ("::ffff:198.51.7.1", false),
            ("2a00:1:2::3", false),
            ("8.8.4.4", false),
            ("203.0.114.7", false),
            ("::ffff:203.0.114.7", false),
            ("2a01::7", false),
            ("2a01::8", true),
        ] {
            assert_eq!(r.allows(ip(address)), allowed, "{address}");
        }
    }

    #[test]
    fn loopback_only_with_dev_mode() {
        let dev = relay("[security]\ndev_mode = true\n", &[], &["127.0.0.1"]);
        assert!(dev.allows(ip("127.0.0.1")));
        assert!(dev.allows(ip("127.0.0.53")));
        assert!(dev.allows(ip("::1")));
        assert!(!dev.allows(ip("10.0.0.1")));
        assert!(!dev.allows(ip("192.168.1.1")));
        let denied = relay(
            "[security]\ndev_mode = true\n[features]\nssh_relay_deny = [\"127.0.0.0/8\"]\n",
            &[],
            &[],
        );
        assert!(!denied.allows(ip("127.0.0.1")));
        let production = relay("", &[], &[]);
        assert!(!production.allows(ip("127.0.0.1")));
    }

    #[tokio::test]
    async fn names_with_one_blocked_address_are_unknown() {
        let r = relay(
            "",
            &[
                ("mixed.test", &["8.8.8.8", "10.0.0.1"]),
                ("inside.test", &["192.168.1.10"]),
                ("empty.test", &[]),
            ],
            &[],
        );
        for name in ["mixed.test", "inside.test", "empty.test", "missing.test"] {
            assert_eq!(
                r.dial(&Host::Name(name.into()), 22).await.err(),
                Some(DialError::Unknown),
                "{name}"
            );
        }
        assert_eq!(
            r.dial(&Host::Ip(ip("10.0.0.1")), 22).await.err(),
            Some(DialError::NotAllowed)
        );
    }
}
