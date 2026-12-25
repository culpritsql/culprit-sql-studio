//! The addresses that SQL Server's drivers write: Microsoft's JDBC driver, jTDS and ADO.NET.
use culprit_model::server_address::{
    AddressFormat, AddressKind, Reading, Separator, ServerAddress, ServerName, Unreadable, named_values, owned_values,
    semicolon_address, semicolon_values, split_url_host_port,
};

pub(crate) const FORMATS: &[AddressFormat] = &[
    AddressFormat { kind: AddressKind::Url, read: read_jdbc, values: |text| url_values(text, JDBC) },
    AddressFormat { kind: AddressKind::ImportedUrl, read: read_jtds, values: |text| url_values(text, JTDS) },
    AddressFormat {
        kind: AddressKind::SemicolonValues,
        read: |text| semicolon_address(text, ServerName::Server),
        values: semicolon_values,
    },
];

const JDBC: &str = "jdbc:sqlserver:";
const JTDS: &str = "jdbc:jtds:sqlserver://";

fn after_scheme<'a>(text: &'a str, scheme: &str) -> Option<&'a str> {
    let (head, rest) = text.split_at_checked(scheme.len())?;
    head.eq_ignore_ascii_case(scheme).then_some(rest)
}

/// `//host:port;name=value;…`
fn read_jdbc(text: &str) -> Reading<ServerAddress> {
    Some(jdbc_address(after_scheme(text, JDBC)?))
}

fn jdbc_address(rest: &str) -> Result<ServerAddress, Unreadable> {
    let (host, values) = host_and_values(rest.strip_prefix("//").ok_or(Unreadable)?)?;
    let (host, port) = split_url_host_port(host)?;
    let mut address = ServerAddress { host, port, ..Default::default() };
    for (name, value) in plain_values(values)? {
        match name.to_ascii_lowercase().as_str() {
            "databasename" | "database" => address.database = Some(value),
            "user" | "username" => address.user = Some(value),
            "password" | "pwd" => address.password = Some(value.into()),
            _ => address.options.push((name.to_owned(), value)),
        }
    }
    address.with_host()
}

/// `host:port/database;name=value;…`. The database in the path comes before one among the values. A password isn't
/// taken over. If the values can't be told apart, the server is still read.
fn read_jtds(text: &str) -> Reading<ServerAddress> {
    Some(jtds_address(after_scheme(text, JTDS)?))
}

fn jtds_address(rest: &str) -> Result<ServerAddress, Unreadable> {
    let (server, values) = host_and_values(rest)?;
    let (host, database) = server.split_once('/').unwrap_or((server, ""));
    let (host, port) = split_url_host_port(host)?;
    let named = |value: &str| (!value.is_empty()).then(|| value.to_owned());
    let mut address = ServerAddress { host, port, database: named(database), ..Default::default() };
    let Ok(read) = plain_values(values) else {
        let parts = values.split(';').filter(|part| !part.trim().is_empty()).count().max(1);
        address.unread_options = u32::try_from(parts).unwrap_or(u32::MAX);
        return address.with_host();
    };
    for (name, value) in read {
        match name.to_ascii_lowercase().as_str() {
            "databasename" | "database" => address.database = address.database.or_else(|| named(&value)),
            "user" | "username" => address.user = address.user.or_else(|| named(&value)),
            "password" | "pwd" => {}
            _ => address.options.push((name.to_owned(), value)),
        }
    }
    address.with_host()
}

fn url_values(text: &str, scheme: &str) -> Reading<Vec<(String, String)>> {
    let rest = after_scheme(text, scheme)?;
    Some(host_and_values(rest).and_then(|(_, values)| plain_values(values)).map(owned_values))
}

fn host_and_values(rest: &str) -> Result<(&str, &str), Unreadable> {
    if rest.contains('#') { Err(Unreadable) } else { Ok(rest.split_once(';').unwrap_or((rest, ""))) }
}

/// Both JDBC drivers put a value with special characters in braces. Culprit doesn't read those.
fn plain_values(values: &str) -> Result<Vec<(&str, String)>, Unreadable> {
    let read = named_values(values, Separator::Semicolon)?;
    if read.iter().any(|(_, value)| value.starts_with('{')) { Err(Unreadable) } else { Ok(read) }
}

#[cfg(test)]
mod tests;
