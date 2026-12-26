use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::borrow::Cow;
use ts_rs::TS;

/// A stable quarantine rule obtained from a code-owned locator or validated on read.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, TS)]
#[serde(transparent)]
#[ts(export, type = "string")]
pub struct NamedRule(Cow<'static, str>);

impl NamedRule {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Treat malformed journal data as an absent rule.
    pub fn read<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Self>, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Saved {
            Rule(NamedRule),
            Invalid(serde::de::IgnoredAny),
        }
        Ok(match Saved::deserialize(deserializer)? {
            Saved::Rule(rule) => Some(rule),
            Saved::Invalid(_) => None,
        })
    }
}

impl<'de> Deserialize<'de> for NamedRule {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SavedName;

        impl serde::de::Visitor<'_> for SavedName {
            type Value = NamedRule;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a named rule")
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<NamedRule, E> {
                if valid(value.as_bytes(), true) {
                    Ok(NamedRule(Cow::Owned(value.to_owned())))
                } else {
                    Err(E::custom("invalid saved rule"))
                }
            }
        }

        deserializer.deserialize_str(SavedName)
    }
}

const MAX_LOCATOR_BYTES: usize = 128;
const UNKNOWN: &str = "unknown";

/// A rule locator constructed by the source macro or validated at the fleet wire boundary.
#[derive(Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub struct RuleLocator(Spelling);

#[derive(Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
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

    /// A spelling that was saved or reported earlier. It is never promoted to static storage.
    pub fn reported(spelling: &str) -> Self {
        if valid(spelling.as_bytes(), true) || valid(spelling.as_bytes(), false) {
            Self(Spelling::Reported(spelling.into()))
        } else {
            Self(Spelling::Code(UNKNOWN))
        }
    }

    pub(super) fn code_rule(&self) -> Option<NamedRule> {
        match self.0 {
            Spelling::Code(value) if valid(value.as_bytes(), true) => Some(NamedRule(Cow::Borrowed(value))),
            _ => None,
        }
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

/// Fleet events are a wire boundary.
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
        Reported::Text(value) => RuleLocator::reported(&value),
        Reported::Invalid(_) => RuleLocator(Spelling::Code(UNKNOWN)),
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

#[cfg(test)]
mod tests {
    use crate::{
        Error,
        error::{ErrorDiagnostic, RuleLocator},
        locate_error,
    };
    use serde_json::json;

    #[test]
    fn only_a_named_code_locator_yields_a_quarantine_rule() {
        let code = locate_error!(Error::internal("fixture"), "collector.test.named_rule");
        let named = code.diagnostic().unwrap().code_rule().unwrap();
        assert_eq!(named.as_str(), "collector.test.named_rule");
        let line = locate_error!(Error::internal("fixture"));
        assert!(line.diagnostic().unwrap().code_rule().is_none());
        let reported: ErrorDiagnostic = serde_json::from_value(json!({"locator": named.as_str()})).unwrap();
        assert_eq!(reported.locator(), Some(named.as_str()));
        assert!(reported.code_rule().is_none());
        let saved = Error::internal("fixture").with_locator(RuleLocator::reported(named.as_str()));
        assert_eq!(saved.diagnostic().unwrap().locator(), Some(named.as_str()));
        assert!(saved.diagnostic().unwrap().code_rule().is_none());
        let broken = Error::internal("fixture").with_locator(RuleLocator::reported("SELECT 1"));
        assert_eq!(broken.diagnostic().unwrap().locator(), Some("unknown"));
    }
}
