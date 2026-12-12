//! Credential-free proxy endpoints shared by HTTP adapters and cloud CLI launchers.
//! This module validates syntax only. Each caller chooses its own environment policy.

use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ProxyScheme {
    Http,
    Https,
    Socks4,
    Socks4A,
    Socks5,
    Socks5h,
}

pub struct ProxyEndpoint<'a> {
    pub scheme: ProxyScheme,
    pub host: &'a str,
    pub port: Option<u16>,
}

fn is_valid_dns_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    let mut last = "";
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return false;
        }
        last = label;
    }
    !last.bytes().all(|byte| byte.is_ascii_digit())
}

fn parse_proxy_port(port: &str) -> Option<u16> {
    if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    port.parse::<u16>().ok().filter(|&p| p > 0)
}

impl<'a> ProxyEndpoint<'a> {
    /// Accept only credential-free proxy authorities. The optional trailing root
    /// slash has no request path. Retain brackets on IPv6 hosts for HTTP builders.
    pub fn parse(raw: &'a str) -> Option<Self> {
        if raw.is_empty() || raw.bytes().any(|byte| byte <= 0x20 || byte >= 0x7f) || raw.contains('\\') {
            return None;
        }
        let (scheme, rest) = raw.split_once("://")?;
        let protocol = match scheme.to_ascii_lowercase().as_str() {
            "http" => ProxyScheme::Http,
            "https" => ProxyScheme::Https,
            "socks4" => ProxyScheme::Socks4,
            "socks4a" => ProxyScheme::Socks4A,
            "socks5" => ProxyScheme::Socks5,
            "socks5h" => ProxyScheme::Socks5h,
            _ => return None,
        };
        if rest.contains('?') || rest.contains('#') {
            return None;
        }
        let authority = match rest.split_once('/') {
            Some((authority, "")) => authority,
            Some(_) => return None,
            None => rest,
        };
        if authority.is_empty() || authority.contains('@') || authority.contains('%') {
            return None;
        }
        if let Some(ipv6_rest) = authority.strip_prefix('[') {
            let (addr, tail) = ipv6_rest.split_once(']')?;
            if addr.parse::<Ipv6Addr>().is_err() {
                return None;
            }
            let port = if tail.is_empty() {
                None
            } else {
                let port_str = tail.strip_prefix(':')?;
                Some(parse_proxy_port(port_str)?)
            };
            let bracketed_host = &authority[..=addr.len() + 1];
            Some(Self { scheme: protocol, host: bracketed_host, port })
        } else {
            let (host, port) = match authority.split_once(':') {
                Some((host, port_str)) => {
                    if port_str.contains(':') {
                        return None;
                    }
                    (host, Some(parse_proxy_port(port_str)?))
                }
                None => (authority, None),
            };
            if host.parse::<Ipv4Addr>().is_err() && !is_valid_dns_host(host) {
                return None;
            }
            Some(Self { scheme: protocol, host, port })
        }
    }
}
/// Reject credential markers and control characters before a bypass list
/// reaches a client or a child process.
pub fn validate_bypass_list(raw: &str) -> Option<&str> {
    if raw.bytes().any(|byte| !(0x20..0x7f).contains(&byte))
        || raw.contains('@')
        || raw.contains('%')
        || raw.contains('?')
        || raw.contains('#')
        || raw.contains('\\')
        || raw.contains("://")
    {
        return None;
    }
    for entry in raw.split(',') {
        let entry = entry.trim();
        if entry.is_empty() || entry == "*" {
            continue;
        }
        if entry.bytes().any(|byte| byte.is_ascii_whitespace())
            || entry.contains("//")
            || !entry.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':' | b'[' | b']' | b'*' | b'/')
            })
        {
            return None;
        }
    }
    Some(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_authority_and_empty_root_are_unambiguous() {
        let proxy = ProxyEndpoint::parse("HTTPS://[2001:db8::1]:8080/").unwrap();
        assert!(proxy.scheme == ProxyScheme::Https);
        assert_eq!(proxy.host, "[2001:db8::1]");
        assert_eq!(proxy.port, Some(8080));
        assert_eq!(ProxyEndpoint::parse("socks5h://proxy.internal").unwrap().port, None);
        for invalid in [
            "http://user@proxy",
            "http://host:0",
            "http://host:65536",
            "http://host/extra",
            "http://host//",
            "http://[::1]x",
            "https://127.0.0.999",
            "http://host?key=value",
        ] {
            assert!(ProxyEndpoint::parse(invalid).is_none());
        }
    }

    #[test]
    fn proxy_bypass_does_not_accept_credentials_or_multiline_values() {
        let valid = "localhost, .internal,10.0.0.0/8,[::1]";
        assert_eq!(validate_bypass_list(valid), Some(valid));
        for invalid in ["localhost\n", "user@host", "host:80?key", "localhost,protocol://proxy"] {
            assert!(validate_bypass_list(invalid).is_none());
        }
    }
}
