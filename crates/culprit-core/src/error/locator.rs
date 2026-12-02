use serde::{Deserialize, Deserializer, Serialize, Serializer};

const MAX_LOCATOR_BYTES: usize = 128;
const UNKNOWN: &str = "unknown";

/// A rule locator constructed by the source macro or validated at the fleet wire boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleLocator(Spelling);

#[derive(Clone, Debug, PartialEq, Eq)]
enum Spelling {
    Code(&'static str),
    Reported(Box<str>),
}

impl RuleLocator {
    #[doc(hidden)]
    pub const fn __new_code_rule_locator(value: &'static str, named: bool) -> Self {
        assert!(valid(value.as_bytes(), named), "invalid rule locator");
        Self(Spelling::Code(value))
    }

    pub(super) fn as_str(&self) -> &str {
        match &self.0 {
            Spelling::Code(value) => value,
            Spelling::Reported(value) => value,
        }
    }
}

impl Serialize for RuleLocator {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// Fleet events are a wire boundary. Reported spellings are never promoted to static storage.
pub(super) fn deserialize_reported<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<RuleLocator>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Reported {
        Text(String),
        Invalid(serde::de::IgnoredAny),
    }
    Ok(Some(match Reported::deserialize(deserializer)? {
        Reported::Text(value) if valid(value.as_bytes(), true) || valid(value.as_bytes(), false) => {
            RuleLocator(Spelling::Reported(value.into_boxed_str()))
        }
        _ => RuleLocator(Spelling::Code(UNKNOWN)),
    }))
}

const fn valid(bytes: &[u8], named: bool) -> bool {
    if bytes.is_empty() || bytes.len() > MAX_LOCATOR_BYTES {
        return false;
    }
    let mut at = 0;
    let mut dotted = false;
    loop {
        if at == bytes.len() || !identifier_start(bytes[at], named) {
            return false;
        }
        at += 1;
        while at < bytes.len() && identifier_continue(bytes[at], named) {
            at += 1;
        }
        if named {
            if at == bytes.len() {
                return dotted;
            }
            if bytes[at] != b'.' {
                return false;
            }
            dotted = true;
            at += 1;
        } else {
            if at == bytes.len() || bytes[at] != b':' {
                return false;
            }
            at += 1;
            if at < bytes.len() && bytes[at] == b':' {
                at += 1;
            } else {
                return valid_line(bytes, at);
            }
        }
    }
}

const fn identifier_start(byte: u8, named: bool) -> bool {
    byte.is_ascii_lowercase() || !named && (byte.is_ascii_uppercase() || byte == b'_')
}

const fn identifier_continue(byte: u8, named: bool) -> bool {
    identifier_start(byte, named) || byte.is_ascii_digit() || byte == b'_'
}

const fn valid_line(bytes: &[u8], mut at: usize) -> bool {
    if at == bytes.len() || bytes[at] == b'0' {
        return false;
    }
    let mut line = 0u32;
    while at < bytes.len() {
        let digit = bytes[at];
        if !digit.is_ascii_digit() {
            return false;
        }
        let Some(next) = line.checked_mul(10) else { return false };
        let Some(next) = next.checked_add((digit - b'0') as u32) else { return false };
        line = next;
        at += 1;
    }
    true
}
