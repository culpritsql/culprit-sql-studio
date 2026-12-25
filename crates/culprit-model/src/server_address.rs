//! How the drivers of an engine write the address of a server. Each engine reads its own formats. Shared code asks the
//! engines in their order, and it decides what a person's own choice of an engine changes.
use crate::Secret;

mod named_values;
pub use named_values::{Separator, named_values};

/// What a text says about a server. The options are still as they were written: the engine's profile judges them.
#[derive(Default)]
pub struct ServerAddress {
    pub host: String,
    pub port: Option<u16>,
    pub database: Option<String>,
    pub user: Option<String>,
    pub password: Option<Secret>,
    pub options: Vec<(String, String)>,
    /// Options that couldn't be told apart. An import says how many it left out.
    pub unread_options: u32,
}

/// The text can't be read. This never says what is wrong with it, because the text may hold a password.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unreadable;

/// `None` if the text is in another format.
pub type Reading<T> = Option<Result<T, Unreadable>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressKind {
    /// A URL whose scheme names the engine. No choice of another engine changes that.
    Url,
    /// A URL of a driver that Culprit doesn't use itself. It is read when another tool's connections are imported.
    ImportedUrl,
    /// Named values in a notation that only this engine's tools use. They name the engine as a URL does.
    NamedValues,
    /// Named values between semicolons. Drivers of several engines write them, so each engine reads only its own.
    SemicolonValues,
}

/// Each name with its value, as they were written.
pub type WrittenValues = Vec<(String, String)>;

pub struct AddressFormat {
    pub kind: AddressKind,
    pub read: fn(&str) -> Reading<ServerAddress>,
    /// Every named value as it was written, whether or not `read` knows its name.
    pub values: fn(&str) -> Reading<WrittenValues>,
}

/// Which name a text with semicolons has for its server. Drivers of different engines use different ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerName {
    Host,
    Server,
}

/// `Server=db;Database=shop` or `Host=db;Database=shop`. The name for the server tells the engines apart, so each engine
/// says which one its drivers use.
pub fn semicolon_address(text: &str, own: ServerName) -> Reading<ServerAddress> {
    let (address, name) = semicolon_values_as_address(text).ok()?;
    (name == own).then_some(Ok(address))
}

pub fn semicolon_values(text: &str) -> Reading<WrittenValues> {
    Some(named_values(text, Separator::Semicolon).map(owned_values))
}

pub fn owned_values(values: Vec<(&str, String)>) -> WrittenValues {
    values.into_iter().map(|(name, value)| (name.to_owned(), value)).collect()
}

fn semicolon_values_as_address(text: &str) -> Result<(ServerAddress, ServerName), Unreadable> {
    let mut address = ServerAddress::default();
    let mut server = ServerName::Server;
    for (name, value) in named_values(text, Separator::Semicolon)? {
        match name.to_ascii_lowercase().as_str() {
            "server" | "data source" | "address" | "addr" | "network address" => {
                (address.host, address.port) = split_host_port(value.trim_start_matches("tcp:"), ',')?;
            }
            "host" => {
                server = ServerName::Host;
                address.host = value;
            }
            "port" => address.port = Some(value.parse().map_err(|_| Unreadable)?),
            "database" | "initial catalog" => address.database = Some(value),
            "user id" | "uid" | "user" | "username" => address.user = Some(value),
            "password" | "pwd" => address.password = Some(value.into()),
            "dbname" | "hostaddr" => return Err(Unreadable),
            _ => address.options.push((name.to_owned(), value)),
        }
    }
    address.checked().map(|address| (address, server))
}

impl ServerAddress {
    /// A host that holds a part of another value shows that the text was taken apart in the wrong places.
    pub fn checked(self) -> Result<Self, Unreadable> {
        let mistaken = self.host.chars().any(char::is_whitespace) || self.host.contains(['=', ';', '@']);
        if mistaken { Err(Unreadable) } else { self.with_host() }
    }

    pub fn with_host(self) -> Result<Self, Unreadable> {
        if self.host.is_empty() { Err(Unreadable) } else { Ok(self) }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostProblem {
    /// Characters that no host in a URL has.
    Characters,
    /// `[::1` without its closing bracket.
    OpenBracket,
    Port,
}

impl From<HostProblem> for Unreadable {
    fn from(_: HostProblem) -> Self {
        Self
    }
}

pub fn split_url_host_port(raw: &str) -> Result<(String, Option<u16>), HostProblem> {
    if raw.chars().any(char::is_whitespace) || raw.contains(['(', ')', '=', ';', '@', '%', '/', '\\', '#', ',']) {
        return Err(HostProblem::Characters);
    }
    split_host_port(raw, ':')
}

pub fn split_host_port(raw: &str, separator: char) -> Result<(String, Option<u16>), HostProblem> {
    let raw = raw.trim();
    if let Some(stripped) = raw.strip_prefix('[') {
        let (host, rest) = stripped.split_once(']').ok_or(HostProblem::OpenBracket)?;
        let port = if rest.is_empty() {
            None
        } else {
            Some(parse_port(rest.strip_prefix(separator).ok_or(HostProblem::Characters)?)?)
        };
        return Ok((host.to_owned(), port));
    }
    match raw.rsplit_once(separator) {
        Some((host, port)) => Ok((host.trim().to_owned(), Some(parse_port(port)?))),
        None => Ok((raw.to_owned(), None)),
    }
}

fn parse_port(port: &str) -> Result<u16, HostProblem> {
    port.trim().parse().map_err(|_| HostProblem::Port)
}

#[cfg(test)]
mod tests;
