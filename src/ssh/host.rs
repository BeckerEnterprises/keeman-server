//! The `host` of a `connect` message: a host name in ASCII (labels of
//! `A–Z a–z 0–9 _ -`, 1–63 characters each, at most 253 in all, no final
//! dot), an IPv4 address in dotted notation or an IPv6 address without
//! brackets. Clients apply IDNA to other names first.

use std::net::IpAddr;

/// Longest host name.
pub const MAX_LEN: usize = 253;
/// Longest label of a host name.
const MAX_LABEL: usize = 63;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Host {
    Ip(IpAddr),
    Name(String),
}

/// The host of a `connect` message, or `None` (close `4400`).
pub fn parse(text: &str) -> Option<Host> {
    if text.is_empty() || text.len() > MAX_LEN {
        return None;
    }
    // Strict forms only: dotted decimal without leading zeros, IPv6 without
    // brackets or zone.
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Some(Host::Ip(ip));
    }
    let valid = text.split('.').all(|label| {
        (1..=MAX_LABEL).contains(&label.len())
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    });
    valid.then(|| Host::Name(text.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_addresses() {
        assert_eq!(
            parse("web01.example.org"),
            Some(Host::Name("web01.example.org".into()))
        );
        assert_eq!(
            parse("xn--bcher-kva.example"),
            Some(Host::Name("xn--bcher-kva.example".into()))
        );
        assert_eq!(parse("_srv.Host-1"), Some(Host::Name("_srv.Host-1".into())));
        assert_eq!(parse("localhost"), Some(Host::Name("localhost".into())));
        assert_eq!(parse("8.8.8.8"), Some(Host::Ip("8.8.8.8".parse().unwrap())));
        assert_eq!(
            parse("2001:4860:4860::8888"),
            Some(Host::Ip("2001:4860:4860::8888".parse().unwrap()))
        );
        assert_eq!(
            parse("::ffff:127.0.0.1"),
            Some(Host::Ip("::ffff:127.0.0.1".parse().unwrap()))
        );
        let longest = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        ]
        .join(".");
        assert_eq!(longest.len(), MAX_LEN);
        assert!(parse(&longest).is_some());
    }

    #[test]
    fn rejects_everything_else() {
        let too_long = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(62),
        ]
        .join(".");
        for text in [
            "",
            " web01.example.org",
            "web01.example.org.",
            ".example.org",
            "a..b",
            "bücher.example",
            "user@host",
            "host:22",
            "[::1]",
            "fe80::1%eth0",
            "a/b",
            "-o ProxyCommand=x",
            &"a".repeat(64),
            &too_long,
        ] {
            assert_eq!(parse(text), None, "{text:?}");
        }
    }

    #[test]
    fn odd_ipv4_forms_are_names_and_checked_after_resolving() {
        // Not addresses in the strict form; whatever a resolver makes of them
        // goes through the same checks as any other name.
        for text in ["127.1", "0x7f.0.0.1", "2130706433", "010.0.0.1"] {
            assert_eq!(parse(text), Some(Host::Name(text.into())), "{text}");
        }
    }
}
