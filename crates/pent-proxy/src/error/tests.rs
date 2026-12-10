//! The unit tests of the errors of the proxy.

use super::*;

#[test]
fn test_proxy_error_display_bind() {
    let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let err = ProxyError::Bind {
        addr,
        source: std::io::Error::new(std::io::ErrorKind::AddrInUse, "in use"),
    };
    assert!(err.to_string().contains("127.0.0.1:8080"));
}

#[test]
fn test_proxy_error_display_domain_blocked() {
    let err = ProxyError::DomainBlocked {
        domain: "evil.com".to_string(),
    };
    assert!(err.to_string().contains("evil.com"));
}

#[test]
fn test_proxy_error_display_dns_resolution() {
    let err = ProxyError::DnsResolution {
        domain: "test.com".to_string(),
        message: "NXDOMAIN".to_string(),
    };
    assert!(err.to_string().contains("test.com"));
    assert!(err.to_string().contains("NXDOMAIN"));
}
