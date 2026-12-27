//! The addresses that PostgreSQL's drivers write besides its URLs: libpq's `host=db dbname=shop` and Npgsql's
//! `Host=db;Database=shop`.
use culprit_model::server_address::{
    AddressFormat, AddressKind, Reading, Separator, ServerAddress, ServerName, Unreadable, named_values, owned_values,
    semicolon_address, semicolon_values,
};

pub(crate) const FORMATS: &[AddressFormat] = &[
    AddressFormat { kind: AddressKind::NamedValues, read: read_libpq, values: libpq_values },
    AddressFormat {
        kind: AddressKind::SemicolonValues,
        read: |text| semicolon_address(text, ServerName::Host),
        values: semicolon_values,
    },
];

/// A text that isn't libpq's may still be in another format.
fn read_libpq(text: &str) -> Reading<ServerAddress> {
    libpq_address(text).ok().map(Ok)
}

fn libpq_values(text: &str) -> Reading<Vec<(String, String)>> {
    Some(named_values(text, Separator::Space).map(owned_values))
}

fn libpq_address(text: &str) -> Result<ServerAddress, Unreadable> {
    let mut address = ServerAddress::default();
    for (name, value) in named_values(text, Separator::Space)? {
        if name.bytes().any(|byte| byte.is_ascii_uppercase()) {
            return Err(Unreadable);
        }
        match name {
            "host" | "hostaddr" => address.host = value,
            "port" => address.port = Some(value.parse().map_err(|_| Unreadable)?),
            "dbname" => address.database = Some(value),
            "user" => address.user = Some(value),
            "password" => address.password = Some(value.into()),
            "server" | "database" | "uid" | "pwd" | "username" => return Err(Unreadable),
            _ => address.options.push((name.to_owned(), value)),
        }
    }
    address.checked()
}

#[cfg(test)]
mod tests;
