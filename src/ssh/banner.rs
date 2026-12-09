//! The SSH identification of the host (RFC 4253, section 4.2): a line that
//! begins with `SSH-2.0-` or `SSH-1.99-`. Other lines may come first, but
//! not starting with `SSH-`, and all of it within 8 KiB. Until it has been
//! seen, the relay forwards nothing from the client.

/// Bytes read at most while waiting for the identification.
pub const LIMIT: usize = 8 * 1024;

const IDENTIFICATIONS: [&[u8]; 2] = [b"SSH-2.0-", b"SSH-1.99-"];

#[derive(Debug, PartialEq, Eq)]
pub enum Scan {
    /// The identification has arrived.
    Found,
    /// Read more.
    More,
    /// Another protocol, SSH 1, or no identification within the limit.
    NotSsh,
}

enum Line {
    Ssh,
    /// Another line before the identification.
    Other,
    /// Another SSH version.
    OtherSsh,
    /// Too short to decide.
    Open,
}

fn classify(line: &[u8]) -> Line {
    if IDENTIFICATIONS.iter().any(|id| line.starts_with(id)) {
        return Line::Ssh;
    }
    if IDENTIFICATIONS.iter().any(|id| id.starts_with(line)) {
        return Line::Open;
    }
    if line.starts_with(b"SSH-") {
        return Line::OtherSsh;
    }
    Line::Other
}

/// Looks at everything read so far.
pub fn scan(data: &[u8]) -> Scan {
    let more = || {
        if data.len() >= LIMIT {
            Scan::NotSsh
        } else {
            Scan::More
        }
    };
    let mut start = 0;
    loop {
        let line = data.get(start..).unwrap_or_default();
        match classify(line) {
            Line::Ssh => return Scan::Found,
            Line::OtherSsh => return Scan::NotSsh,
            Line::Open => return more(),
            Line::Other => {}
        }
        match line.iter().position(|&b| b == b'\n') {
            Some(end) => start += end + 1,
            None => return more(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_identification() {
        assert_eq!(scan(b"SSH-2.0-OpenSSH_9.9\r\n"), Scan::Found);
        assert_eq!(scan(b"SSH-2.0-"), Scan::Found);
        assert_eq!(scan(b"SSH-1.99-Old\r\n"), Scan::Found);
        assert_eq!(
            scan(b"Welcome\r\nAuthorised use only\r\nSSH-2.0-x\r\n"),
            Scan::Found
        );
        assert_eq!(scan(b"banner\nSSH-2.0-x"), Scan::Found);
    }

    #[test]
    fn waits_for_more() {
        for data in [
            &b""[..],
            b"S",
            b"SSH-",
            b"SSH-2.0",
            b"SSH-1.9",
            b"Welcome\r\n",
            b"Welc",
        ] {
            assert_eq!(
                scan(data),
                Scan::More,
                "{:?}",
                String::from_utf8_lossy(data)
            );
        }
    }

    #[test]
    fn rejects_other_ssh_versions_at_once() {
        for data in [
            &b"SSH-1.5-Old\r\n"[..],
            b"SSH-3.0-x",
            b"banner\r\nSSH-1.5-x\r\n",
        ] {
            assert_eq!(
                scan(data),
                Scan::NotSsh,
                "{:?}",
                String::from_utf8_lossy(data)
            );
        }
    }

    #[test]
    fn other_protocols_look_like_banner_lines_until_the_limit() {
        // Lines of another protocol may precede an identification, so they
        // fail only at 8 KiB or at the time limit.
        for data in [
            &b"HTTP/1.1 400 Bad Request\r\n"[..],
            b"220 mail.example.org ESMTP\r\n",
        ] {
            assert_eq!(
                scan(data),
                Scan::More,
                "{:?}",
                String::from_utf8_lossy(data)
            );
        }
        let smtp = b"220 mail.example.org ESMTP\r\n".repeat(LIMIT / 28 + 1);
        assert_eq!(scan(&smtp[..LIMIT]), Scan::NotSsh);
    }

    #[test]
    fn gives_up_after_eight_kibibytes() {
        let mut data = vec![b'x'; LIMIT - 1];
        assert_eq!(scan(&data), Scan::More);
        data.push(b'x');
        assert_eq!(scan(&data), Scan::NotSsh);
        let mut lines = b"line\r\n".repeat(LIMIT / 6);
        lines.truncate(LIMIT - 4);
        lines.extend_from_slice(b"SSH-");
        assert_eq!(scan(&lines), Scan::NotSsh);
        let mut fits = b"line\r\n".repeat(10);
        fits.extend_from_slice(b"SSH-2.0-x\r\n");
        assert_eq!(scan(&fits), Scan::Found);
    }
}
