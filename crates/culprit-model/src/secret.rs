use std::ops::Deref;

use serde::{Deserialize, Deserializer};
pub use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Owned credential material. Its allocation is wiped when the owner drops it.
#[derive(Default)]
pub struct Secret<T: Zeroize = String>(Zeroizing<T>);

impl<T: Zeroize> ZeroizeOnDrop for Secret<T> {}

impl<T: Zeroize> Secret<T> {
    pub fn new(value: T) -> Self {
        Self(Zeroizing::new(value))
    }

    pub fn expose_value(&self) -> &T {
        &self.0
    }

    pub fn expose_value_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl Secret<String> {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<T: Zeroize + Deref> Secret<T> {
    pub fn expose_secret(&self) -> &T::Target {
        &self.0
    }
}

impl<T: Zeroize + Clone> Secret<T> {
    pub fn copy_secret(&self) -> Self {
        Self(self.0.clone())
    }
}

impl From<String> for Secret {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for Secret {
    fn from(value: &str) -> Self {
        Self::new(value.to_owned())
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::from)
    }
}

/// Whether a name carries a password or a key: an address with a user in it, or an assignment like `password=`.
/// Readers may see a name, but an application can report its whole connection string as its name.
pub fn carries_secret(name: &str) -> bool {
    const ASSIGNED: [&str; 8] =
        ["password", "passwd", "pwd", "secret", "token", "accountkey", "accesskey", "sharedaccesssignature"];
    let mut addresses = name.split("://").skip(1).filter_map(|rest| rest.split_whitespace().next());
    if addresses.any(|address| address.contains('@') || address.contains("%40")) {
        return true;
    }
    let mut assignments = name.split(['=', ':']);
    // What follows the last separator is a value.
    assignments.next_back();
    assignments.any(|part| {
        let key = part.trim_end_matches([' ', '"', '\'']).to_ascii_lowercase();
        ASSIGNED.iter().any(|assigned| key.ends_with(assigned)) || key.ends_with("?sig") || key.ends_with("&sig")
    })
}

#[cfg(test)]
mod tests {
    use super::carries_secret;

    #[test]
    fn a_name_with_a_password_in_it_is_told_from_a_plain_name() {
        for secret in [
            "TCP://sync:pa55@replica.example:5022",
            "postgres://reader:p/a@replica.example/shop",
            "job for https://reader%40shop:pa55@replica.example",
            "host=replica.example user=reader password=pa55",
            "Server=tcp:replica.example,1433;User ID=reader;Pwd = pa55",
            "\"password\": \"pa55\"",
            "https://store.example/archive?sv=2&sig=pa55",
        ] {
            assert!(carries_secret(secret), "{secret}");
        }
        for name in [
            "TCP://replica.example:5022",
            "'reader'@'%'",
            "svc_token_reader",
            "reader@shop.example",
            "password_resets",
            "app=billing",
            "/var/lib/data:/secret",
            "",
        ] {
            assert!(!carries_secret(name), "{name}");
        }
    }
}
