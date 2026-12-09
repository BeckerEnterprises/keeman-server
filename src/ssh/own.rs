//! The addresses of the host's own interfaces. Traffic to the host's own
//! public address runs over the loopback interface, so without this list
//! the relay could reach services the firewall blocks only from outside.
//! Read at the start and again when older than 10 minutes; on Linux from
//! `/proc/net/fib_trie` (IPv4) and `/proc/net/if_inet6` (IPv6). Elsewhere the
//! list stays empty, and the check after connecting (local address equals
//! the peer's) still applies.

use std::net::{IpAddr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How old the list may get before it is read again.
pub const REFRESH: Duration = Duration::from_secs(600);

/// Where the addresses come from; tests use a fixed list.
pub trait Source: Send + Sync + 'static {
    fn read(&self) -> Vec<IpAddr>;
}

/// The interfaces of this machine.
pub struct System;

impl Source for System {
    fn read(&self) -> Vec<IpAddr> {
        let mut addresses = std::fs::read_to_string("/proc/net/fib_trie")
            .map(|text| parse_fib_trie(&text))
            .unwrap_or_default();
        addresses.extend(
            std::fs::read_to_string("/proc/net/if_inet6")
                .map(|text| parse_if_inet6(&text))
                .unwrap_or_default(),
        );
        addresses.sort();
        addresses.dedup();
        addresses
    }
}

/// A fixed list.
pub struct Fixed(pub Vec<IpAddr>);

impl Source for Fixed {
    fn read(&self) -> Vec<IpAddr> {
        self.0.clone()
    }
}

pub struct OwnAddresses {
    source: Box<dyn Source>,
    state: Mutex<(Instant, Vec<IpAddr>)>,
}

impl OwnAddresses {
    pub fn new(source: Box<dyn Source>) -> Self {
        let addresses = source.read();
        Self {
            source,
            state: Mutex::new((Instant::now(), addresses)),
        }
    }

    /// Whether `ip` is an address of this host (IPv4-mapped forms included).
    pub fn contains(&self, ip: IpAddr) -> bool {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.0.elapsed() >= REFRESH {
            *state = (Instant::now(), self.source.read());
        }
        let ip = ip.to_canonical();
        state.1.iter().any(|own| own.to_canonical() == ip)
    }
}

/// The local addresses in `/proc/net/fib_trie`: an address line `|-- a.b.c.d`
/// followed by `/32 host LOCAL`.
pub fn parse_fib_trie(text: &str) -> Vec<IpAddr> {
    let mut found = Vec::new();
    let mut current: Option<IpAddr> = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(address) = line.strip_prefix("|-- ") {
            current = address.trim().parse().ok();
        } else if line.starts_with('/')
            && line.ends_with("host LOCAL")
            && let Some(ip) = current
        {
            found.push(ip);
        }
    }
    found.sort();
    found.dedup();
    found
}

/// The addresses in `/proc/net/if_inet6`: 32 hex digits per line first.
pub fn parse_if_inet6(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|line| line.split_whitespace().next())
        .filter_map(|hex| {
            u128::from_str_radix(hex, 16)
                .ok()
                .filter(|_| hex.len() == 32)
        })
        .map(|bits| IpAddr::V6(Ipv6Addr::from(bits)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIB_TRIE: &str = "Main:
  +-- 0.0.0.0/0 3 0 5
     |-- 0.0.0.0
        /0 universe UNICAST
     +-- 127.0.0.0/8 2 0 2
        +-- 127.0.0.0/31 1 0 0
           |-- 127.0.0.0
              /8 host LOCAL
           |-- 127.0.0.1
              /32 host LOCAL
        |-- 127.255.255.255
           /32 link BROADCAST
     +-- 203.0.113.0/24 2 0 2
        |-- 203.0.113.0
           /24 link UNICAST
        |-- 203.0.113.7
           /32 host LOCAL
Local:
  +-- 0.0.0.0/0 3 0 5
     |-- 203.0.113.7
        /32 host LOCAL
";

    const IF_INET6: &str = "00000000000000000000000000000001 01 80 10 80       lo
20010db8000000000000000000000007 02 40 00 00     eth0
fe800000000000000000000000000001 02 40 20 80     eth0
";

    #[test]
    fn reads_the_local_ipv4_addresses() {
        let found = parse_fib_trie(FIB_TRIE);
        let expected: Vec<IpAddr> = ["127.0.0.0", "127.0.0.1", "203.0.113.7"]
            .iter()
            .map(|ip| ip.parse().unwrap())
            .collect();
        assert_eq!(found, expected);
    }

    #[test]
    fn reads_the_ipv6_addresses() {
        let found = parse_if_inet6(IF_INET6);
        let expected: Vec<IpAddr> = ["::1", "2001:db8::7", "fe80::1"]
            .iter()
            .map(|ip| ip.parse().unwrap())
            .collect();
        assert_eq!(found, expected);
        assert!(parse_if_inet6("xyz 01\n0001 02\n").is_empty());
    }

    #[test]
    fn matches_mapped_forms() {
        let own = OwnAddresses::new(Box::new(Fixed(vec!["203.0.113.7".parse().unwrap()])));
        assert!(own.contains("203.0.113.7".parse().unwrap()));
        assert!(own.contains("::ffff:203.0.113.7".parse().unwrap()));
        assert!(!own.contains("203.0.113.8".parse().unwrap()));
    }

    #[test]
    fn the_system_list_is_readable_here() {
        // On Linux the loopback address is always among them.
        if std::path::Path::new("/proc/net/fib_trie").exists() {
            assert!(System.read().contains(&"127.0.0.1".parse().unwrap()));
        }
    }
}
