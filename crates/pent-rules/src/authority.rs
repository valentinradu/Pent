//! The parse of an authority: `host`, `host:port`, `[v6]` or `[v6]:port`.
//!
//! The proxy reads an authority in an HTTP `CONNECT` line, in the URL of a
//! plain HTTP request and in a `Host` header. The settings read one in the
//! URL of the advisor. All of them use [`parse_authority`], so they agree on
//! the IPv6 brackets and on the port.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU16;

/// The host of an authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorityHost<'a> {
    /// An IPv4 address, or an IPv6 address in brackets.
    Ip(IpAddr),
    /// A name, as written. The function does not check the name: the
    /// caller checks it (for example with a domain validator).
    Name(&'a str),
}

/// An authority: a host and an optional port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Authority<'a> {
    host: AuthorityHost<'a>,
    written: &'a str,
    port: Option<NonZeroU16>,
}

impl<'a> Authority<'a> {
    /// The host.
    #[must_use]
    pub const fn host(&self) -> AuthorityHost<'a> {
        self.host
    }

    /// The host as written, with the brackets of an IPv6 address.
    #[must_use]
    pub const fn written_host(&self) -> &'a str {
        self.written
    }

    /// The port, or `None` when the authority has no port.
    #[must_use]
    pub const fn port(&self) -> Option<NonZeroU16> {
        self.port
    }
}

/// An authority that [`parse_authority`] refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AuthorityError {
    /// The authority has no host.
    #[error("the authority has no host")]
    NoHost,
    /// The text in the brackets is not an IPv6 address, or a bracket is
    /// missing.
    #[error("the text in the brackets is not an IPv6 address")]
    BadBrackets,
    /// The host has a colon outside brackets. An IPv6 address must be in
    /// brackets.
    #[error("an IPv6 address must be in brackets")]
    UnbracketedColon,
    /// The text after the colon is empty, is not a decimal number, or is
    /// not in the range 1 to 65535.
    #[error("the port must be a number from 1 to 65535")]
    BadPort,
}

/// Parse `text` as an authority: `host`, `host:port`, `[v6]` or
/// `[v6]:port`.
///
/// The rules:
/// - An IPv6 address must be in brackets, and the brackets hold only an
///   IPv6 address.
/// - A host outside brackets has no colon. A dotted IPv4 address gives
///   [`AuthorityHost::Ip`]; another host gives [`AuthorityHost::Name`].
/// - A port is one or more decimal digits, from 1 to 65535. A colon with no
///   port after it is an error.
///
/// # Errors
/// [`AuthorityError`] when `text` does not obey the rules above.
pub fn parse_authority(text: &str) -> Result<Authority<'_>, AuthorityError> {
    let (written, port) = if text.starts_with('[') {
        let end = text.find(']').ok_or(AuthorityError::BadBrackets)?;
        let (host, rest) = text.split_at(end.saturating_add(1));
        let port = match rest {
            "" => None,
            _ => Some(rest.strip_prefix(':').ok_or(AuthorityError::BadBrackets)?),
        };
        (host, port)
    } else if text.matches(':').nth(1).is_some() {
        return Err(AuthorityError::UnbracketedColon);
    } else {
        match text.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (text, None),
        }
    };
    let host = match written.strip_prefix('[') {
        Some(inner) => {
            let inner = inner.strip_suffix(']').ok_or(AuthorityError::BadBrackets)?;
            let ip = inner
                .parse::<Ipv6Addr>()
                .map_err(|_| AuthorityError::BadBrackets)?;
            AuthorityHost::Ip(IpAddr::V6(ip))
        }
        None if written.is_empty() => return Err(AuthorityError::NoHost),
        None => written
            .parse::<Ipv4Addr>()
            .map_or(AuthorityHost::Name(written), |ip| {
                AuthorityHost::Ip(IpAddr::V4(ip))
            }),
    };
    let port = port.map(parse_port).transpose()?;
    Ok(Authority {
        host,
        written,
        port,
    })
}

/// Parse a port: decimal digits only (no sign, no space), from 1 to 65535.
fn parse_port(text: &str) -> Result<NonZeroU16, AuthorityError> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AuthorityError::BadPort);
    }
    text.parse::<NonZeroU16>()
        .map_err(|_| AuthorityError::BadPort)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn port(n: u16) -> Option<NonZeroU16> {
        NonZeroU16::new(n)
    }

    #[test]
    fn an_ipv4_address_with_and_without_a_port() {
        let a = parse_authority("1.2.3.4:443");
        assert_eq!(
            a.map(|a| a.host()),
            Ok(AuthorityHost::Ip([1, 2, 3, 4].into()))
        );
        assert_eq!(a.map(|a| a.port()), Ok(port(443)));
        assert_eq!(a.map(|a| a.written_host()), Ok("1.2.3.4"));
        let a = parse_authority("127.0.0.1");
        assert_eq!(a.map(|a| a.port()), Ok(None));
        assert_eq!(
            a.map(|a| a.host()),
            Ok(AuthorityHost::Ip(Ipv4Addr::LOCALHOST.into()))
        );
    }

    #[test]
    fn an_ipv6_address_in_brackets() {
        let a = parse_authority("[2001:db8::1]:8080");
        let ip: IpAddr = "2001:db8::1"
            .parse()
            .unwrap_or(IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        assert_eq!(a.map(|a| a.host()), Ok(AuthorityHost::Ip(ip)));
        assert_eq!(a.map(|a| a.port()), Ok(port(8080)));
        assert_eq!(a.map(|a| a.written_host()), Ok("[2001:db8::1]"));
        let a = parse_authority("[::1]");
        assert_eq!(
            a.map(|a| a.host()),
            Ok(AuthorityHost::Ip(Ipv6Addr::LOCALHOST.into()))
        );
        assert_eq!(a.map(|a| a.port()), Ok(None));
    }

    #[test]
    fn a_name_with_and_without_a_port() {
        let a = parse_authority("Example.com:443");
        assert_eq!(a.map(|a| a.host()), Ok(AuthorityHost::Name("Example.com")));
        assert_eq!(a.map(|a| a.port()), Ok(port(443)));
        let a = parse_authority("localhost");
        assert_eq!(a.map(|a| a.host()), Ok(AuthorityHost::Name("localhost")));
        assert_eq!(a.map(|a| a.port()), Ok(None));
        // A name that is not a valid host name is still a name: the caller
        // checks it.
        let a = parse_authority("a@b");
        assert_eq!(a.map(|a| a.host()), Ok(AuthorityHost::Name("a@b")));
    }

    #[test]
    fn a_missing_port_or_a_bad_port_is_an_error() {
        for text in [
            "example.com:",
            "[::1]:",
            "example.com:0",
            "[::1]:0",
            "example.com:65536",
            "example.com:+80",
            "example.com:-1",
            "example.com: 80",
            "example.com:80/x",
            "example.com:x",
        ] {
            assert_eq!(
                parse_authority(text).err(),
                Some(AuthorityError::BadPort),
                "{text}"
            );
        }
        assert_eq!(
            parse_authority("example.com:65535").map(|a| a.port()),
            Ok(port(65535))
        );
        assert_eq!(
            parse_authority("example.com:00080").map(|a| a.port()),
            Ok(port(80))
        );
    }

    #[test]
    fn junk_is_an_error() {
        let cases = [
            ("", AuthorityError::NoHost),
            (":80", AuthorityError::NoHost),
            ("::1", AuthorityError::UnbracketedColon),
            ("::1:443", AuthorityError::UnbracketedColon),
            ("a:b:c", AuthorityError::UnbracketedColon),
            ("[::1", AuthorityError::BadBrackets),
            ("[::1]x", AuthorityError::BadBrackets),
            ("[::1]]:80", AuthorityError::BadBrackets),
            ("[1.2.3.4]:80", AuthorityError::BadBrackets),
            ("[example.com]:80", AuthorityError::BadBrackets),
            ("[]:80", AuthorityError::BadBrackets),
            ("[fe80::1%eth0]:80", AuthorityError::BadBrackets),
        ];
        for (text, error) in cases {
            assert_eq!(parse_authority(text).err(), Some(error), "{text}");
        }
    }
}
