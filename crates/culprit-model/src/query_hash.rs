//! What a server calls every statement of one shape, if that is a number.

use serde::{Deserialize, Serialize};
use std::num::NonZeroU64;
use ts_rs::TS;

/// A hash of eight bytes, written with sixteen capital hexadecimal digits. No text fits into it, so it never has anything to
/// hide.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, TS, crate::EngineOwners)]
#[engine_owners(api = crate)]
#[serde(try_from = "String", into = "String")]
#[ts(type = "string")]
pub struct QueryHash(NonZeroU64);

impl QueryHash {
    /// As a server writes it, with or without `0x`. `None` for anything else, and for zeros, which stand for a hash that isn't
    /// known.
    pub fn read(text: &str) -> Option<Self> {
        const DIGITS: usize = 16;
        let digits = text.strip_prefix("0x").unwrap_or(text);
        if digits.len() != DIGITS || !digits.bytes().all(|digit| digit.is_ascii_hexdigit()) {
            return None;
        }
        u64::from_str_radix(digits, 16).ok().and_then(NonZeroU64::new).map(Self)
    }
}

impl std::fmt::Display for QueryHash {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{:016X}", self.0)
    }
}

impl From<QueryHash> for String {
    fn from(hash: QueryHash) -> Self {
        hash.to_string()
    }
}

/// A saved one has only the spelling that [`Display`](std::fmt::Display) writes.
impl TryFrom<String> for QueryHash {
    type Error = crate::Error;

    fn try_from(saved: String) -> crate::Result<Self> {
        Self::read(&saved).filter(|hash| hash.to_string() == saved).ok_or_else(crate::invalid_source)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hash_is_eight_bytes_and_no_text_fits_into_it() {
        for text in ["0xef52b103e8b9b8ca", "EF52B103E8B9B8CA", "ef52b103e8b9b8ca"] {
            assert_eq!(QueryHash::read(text).unwrap().to_string(), "EF52B103E8B9B8CA");
        }
        assert_eq!(QueryHash::read("0x00000000000000a1").unwrap().to_string(), "00000000000000A1");
        let password = "hash;Pwd=SECRET1";
        for other in ["", "0x", "0x5F", "0x0000000000000000", "+F52B103E8B9B8CA", "0xEF52B103E8B9B8CA0", password] {
            assert_eq!(QueryHash::read(other), None, "{other}");
        }
    }

    #[test]
    fn a_saved_hash_is_read_only_as_it_was_written() {
        let hash = QueryHash::read("0x00000000000000a1").unwrap();
        let saved = serde_json::to_string(&hash).unwrap();
        assert_eq!(saved, r#""00000000000000A1""#);
        assert_eq!(serde_json::from_str::<QueryHash>(&saved).unwrap(), hash);
        for other in ["0x00000000000000A1", "00000000000000a1", "0000000000000000", "hash;Pwd=SECRET1"] {
            assert!(serde_json::from_value::<QueryHash>(other.into()).is_err(), "{other}");
        }
    }
}
