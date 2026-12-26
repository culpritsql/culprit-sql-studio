//! Validated wire names. Provider and registry identifiers preserve their original spelling.

use std::{borrow::Borrow, fmt, ops::Deref};

use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[cfg(not(culprit_browser_catalog))]
use crate::t;
use crate::{Error, Result};

/// Bounds an opaque evidence key without applying the saved alias grammar.
pub fn valid_evidence_key(value: &str) -> bool {
    !value.is_empty() && value.len() <= 512 && !value.chars().any(char::is_control)
}

fn validate_id(value: &str) -> Result<()> {
    if valid_evidence_key(value) && !value.trim().is_empty() { Ok(()) } else { Err(crate::invalid_source()) }
}

#[cfg(not(culprit_browser_catalog))]
fn validate_connection_name(name: &str) -> Result<()> {
    const MAX_ALIAS_BYTES: usize = 64;
    if !name.is_empty()
        && name.len() <= MAX_ALIAS_BYTES
        && !name.starts_with('.')
        && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Ok(());
    }
    Err(Error::invalid(t!("engine.store.bad_name", name = crate::REDACTED_PLACEHOLDER))
        .with_hint(t!("engine.store.bad_name_hint")))
}

macro_rules! string_id {
    ($(#[$doc:meta])* $name:ident, $validate:ident) => {
        $(#[$doc])*
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, TS, crate::EngineOwners)]
        #[engine_owners(api = crate)]
        #[serde(try_from = "String", into = "String")]
        #[ts(type = "string")]
        pub struct $name(String);

        impl $name {
            pub fn parse(value: &str) -> Result<Self> {
                $validate(value)?;
                Ok(Self(value.to_owned()))
            }

            pub fn from_static(value: &'static str) -> Self {
                Self::parse(value).expect("static identifier must be valid")
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }

            pub fn into_string(self) -> String {
                self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = Error;

            fn try_from(value: String) -> Result<Self> {
                $validate(&value)?;
                Ok(Self(value))
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.into_string()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(self.as_str())
            }
        }

        impl Deref for $name {
            type Target = str;

            fn deref(&self) -> &str {
                self.as_str()
            }
        }

        impl Borrow<str> for $name {
            fn borrow(&self) -> &str {
                self.as_str()
            }
        }

        impl PartialEq<&str> for $name {
            fn eq(&self, other: &&str) -> bool {
                self.as_str() == *other
            }
        }

        impl PartialEq<str> for $name {
            fn eq(&self, other: &str) -> bool {
                self.as_str() == other
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                self.as_str()
            }
        }
    };
}

string_id!(CheckId, validate_id);
string_id!(
    /// A provider-registered source identifier.
    SourceId,
    validate_id
);
string_id!(StoreKind, validate_id);
#[cfg(not(culprit_browser_catalog))]
string_id!(ConnectionName, validate_connection_name);
string_id!(MetricKey, validate_id);
string_id!(FindingId, validate_finding_id);

fn validate_finding_id(value: &str) -> Result<()> {
    let (check, subject) = value.split_once(':').ok_or_else(crate::invalid_source)?;
    validate_id(check)?;
    validate_id(subject)
}

impl FindingId {
    pub fn new(check: &CheckId, subject_key: &str) -> Result<Self> {
        validate_id(subject_key)?;
        Self::parse(&format!("{check}:{subject_key}"))
    }

    /// What the check calls the subject of this finding.
    pub fn subject_key(&self) -> &str {
        self.split_once(':').map_or("", |(_, key)| key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_and_registry_ids_keep_their_wire_spelling() {
        let source = SourceId::parse("Custom stats / primary").unwrap();
        assert_eq!(source.as_str(), "Custom stats / primary");
        assert_eq!(serde_json::to_string(&source).unwrap(), r#""Custom stats / primary""#);
        assert_eq!(serde_json::from_str::<SourceId>(r#""Custom stats / primary""#).unwrap(), source);
        assert!(serde_json::from_str::<SourceId>(r#""bad\nsource""#).is_err());
        assert_eq!(StoreKind::parse("custom:archive").unwrap().as_str(), "custom:archive");
        assert_eq!(MetricKey::parse("plugin/custom-reads").unwrap().as_str(), "plugin/custom-reads");
    }

    #[test]
    fn finding_ids_keep_subject_delimiters() {
        let check = CheckId::parse("custom-check").unwrap();
        let finding = FindingId::new(&check, "schema:table").unwrap();
        assert_eq!(finding.as_str(), "custom-check:schema:table");
        assert_eq!(finding.subject_key(), "schema:table");
        assert!(FindingId::new(&check, "").is_err());
    }

    #[cfg(not(culprit_browser_catalog))]
    #[test]
    fn rejected_connection_alias_is_absent_from_every_error_representation() {
        let marker = "private-alias-7ef7";
        let error = ConnectionName::parse(&format!("{marker}/invalid")).unwrap_err();
        assert_eq!(error.code, crate::ErrorCode::InvalidInput);
        assert!(error.hint.as_deref().is_some_and(|hint| !hint.is_empty()));
        for output in [format!("{error}"), format!("{error:?}"), serde_json::to_string(&error).unwrap()] {
            assert!(!output.contains(marker));
        }
    }

    #[cfg(not(culprit_browser_catalog))]
    #[test]
    fn connection_names_follow_the_store_grammar() {
        assert!(ConnectionName::parse("my_db.replica-1").is_ok());
        for name in ["", "..", ".hidden", "my/db", "my db"] {
            assert!(ConnectionName::parse(name).is_err(), "{name}");
        }
    }
}
