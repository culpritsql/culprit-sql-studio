use crate::HttpResponse;
use culprit_model::{error::Error, t};
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    str::FromStr,
};

#[derive(PartialEq, Eq)]
enum Host {
    Dns(String),
    Ip(IpAddr),
}

impl Host {
    fn parse(value: &str) -> Option<Self> {
        if let Some(ip) = value.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
            return Some(Self::Ip(IpAddr::V6(ip.parse().ok()?)));
        }
        if let Ok(ip) = value.parse::<Ipv4Addr>() {
            return Some(Self::Ip(IpAddr::V4(ip)));
        }
        let name = value.strip_suffix('.').unwrap_or(value);
        let valid_label = |label: &str| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        };
        (name.len() <= 253 && name.split('.').all(valid_label)).then(|| Self::Dns(value.to_ascii_lowercase()))
    }

    fn is_loopback_name(&self) -> bool {
        match self {
            Self::Dns(name) => name == "localhost",
            Self::Ip(ip) => matches!(*ip, IpAddr::V4(Ipv4Addr::LOCALHOST) | IpAddr::V6(Ipv6Addr::LOCALHOST)),
        }
    }
}

struct Authority {
    host: Host,
    port: Option<u16>,
}

impl Authority {
    fn parse(value: &str) -> Option<Self> {
        let (host, port) = match value.rsplit_once(':') {
            Some((host, port)) if !value.ends_with(']') => {
                if !port.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                (host, Some(port.parse().ok()?))
            }
            _ => (value, None),
        };
        Some(Self { host: Host::parse(host)?, port })
    }

    fn is_direct(&self, local: SocketAddr) -> bool {
        let destination = local.ip().to_canonical();
        if destination.is_loopback() {
            return self.host.is_loopback_name() && self.port.is_none_or(|port| port == local.port());
        }
        matches!(self.host, Host::Ip(ip) if ip.to_canonical() == destination)
            && self.port.unwrap_or(Scheme::Http.default_port()) == local.port()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scheme {
    Http,
    Https,
}

impl Scheme {
    fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }
}

#[derive(PartialEq, Eq)]
pub struct PublicOrigin {
    scheme: Scheme,
    host: Host,
    port: u16,
}

impl PublicOrigin {
    fn parse(value: &str) -> Option<Self> {
        let (scheme, authority) = value.split_once("://")?;
        Self::from_parts(scheme, authority)
    }

    fn from_parts(scheme: &str, authority: &str) -> Option<Self> {
        let scheme = if scheme.eq_ignore_ascii_case("https") {
            Scheme::Https
        } else if scheme.eq_ignore_ascii_case("http") {
            Scheme::Http
        } else {
            return None;
        };
        let Authority { host, port } = Authority::parse(authority)?;
        Some(Self { scheme, host, port: port.unwrap_or(scheme.default_port()) })
    }

    fn matches(&self, authority: &Authority) -> bool {
        self.host == authority.host && self.port == authority.port.unwrap_or(self.scheme.default_port())
    }

    fn is_accepted(&self, host: &Authority, direct: bool, public_origins: &[Self]) -> bool {
        public_origins.contains(self) || (direct && self.scheme == Scheme::Http && self.matches(host))
    }
}

impl FromStr for PublicOrigin {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value).ok_or_else(|| Error::invalid(t!("archive_web.cli.invalid_public_origin")))
    }
}

pub enum RequestRefusal {
    Host,
    Origin,
    ContentType,
    RequestTarget,
}

impl RequestRefusal {
    pub fn response(self) -> HttpResponse {
        let status = match self {
            Self::Host => {
                eprintln!("{}", t!("archive_web.http.refused_host"));
                403
            }
            Self::Origin => 403,
            Self::ContentType => 415,
            Self::RequestTarget => 400,
        };
        HttpResponse { status, content_type: "text/plain; charset=utf-8", body: Vec::new() }
    }
}

fn singleton_header<'a>(
    headers: &'a BTreeMap<String, String>,
    name: &str,
    duplicate: RequestRefusal,
) -> Result<Option<&'a str>, RequestRefusal> {
    let mut matching = headers.iter().filter(|(key, _)| key.eq_ignore_ascii_case(name));
    let value = matching.next().map(|(_, value)| value.trim_matches([' ', '\t']));
    if matching.next().is_some() { Err(duplicate) } else { Ok(value) }
}

fn checked_path<'a>(
    target: &'a str,
    host: &Authority,
    direct: bool,
    public_origins: &[PublicOrigin],
) -> Result<&'a str, RequestRefusal> {
    if target.contains('#') {
        return Err(RequestRefusal::RequestTarget);
    }
    let path = target.split_once('?').map_or(target, |(path, _)| path);
    if path.starts_with('/') {
        return Ok(path);
    }
    let (scheme, rest) = path.split_once("://").ok_or(RequestRefusal::RequestTarget)?;
    let (authority, path) = rest.find('/').map_or((rest, "/"), |start| rest.split_at(start));
    let origin = PublicOrigin::from_parts(scheme, authority).ok_or(RequestRefusal::RequestTarget)?;
    if !origin.matches(host) || !origin.is_accepted(host, direct, public_origins) {
        return Err(RequestRefusal::RequestTarget);
    }
    Ok(path)
}

pub(crate) fn checked_request_path<'a>(
    local: SocketAddr,
    public_origins: &[PublicOrigin],
    method: &str,
    target: &'a str,
    headers: &BTreeMap<String, String>,
) -> Result<&'a str, RequestRefusal> {
    let host = singleton_header(headers, "host", RequestRefusal::Host)?
        .and_then(Authority::parse)
        .ok_or(RequestRefusal::Host)?;
    let direct = host.is_direct(local);
    if !direct && !public_origins.iter().any(|origin| origin.matches(&host)) {
        return Err(RequestRefusal::Host);
    }
    if let Some(value) = singleton_header(headers, "origin", RequestRefusal::Origin)? {
        let origin = PublicOrigin::parse(value).ok_or(RequestRefusal::Origin)?;
        if !origin.is_accepted(&host, direct, public_origins) {
            return Err(RequestRefusal::Origin);
        }
    }
    let content_type = singleton_header(headers, "content-type", RequestRefusal::ContentType)?;
    if method == "POST"
        && !content_type.is_some_and(|value| {
            let media_type = value.split(';').next().unwrap_or_default();
            media_type.trim_end_matches([' ', '\t']).eq_ignore_ascii_case("application/json")
        })
    {
        return Err(RequestRefusal::ContentType);
    }
    checked_path(target, &host, direct, public_origins)
}
