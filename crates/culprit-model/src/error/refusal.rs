use super::{DatabaseFailure, FailureClass};
use crate::{Error, ErrorCode, format, i18n::Message};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// A version comes from the server, so its length is the server's choice.
const MAX_RELEASE_CHARS: usize = 80;

/// Why a server doesn't get or answer one read, although it is healthy. Only that read rests. An answer that came
/// and can't be used is a `RefusedAnswer`.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub enum SourceRefusal {
    /// The collector starts a read by itself only on the releases that it was approved on.
    UnapprovedRelease {
        /// Like the approved ones, with the name of the product.
        found: String,
        approved: Vec<String>,
    },
    /// The login lacks a right that the read needs.
    MissingRight {
        /// As the server calls it.
        right: String,
    },
    /// The server doesn't keep what the read asks for, because a setting of it is off.
    SwitchedOff {
        /// As the server calls it.
        setting: String,
    },
    /// The read is approved on writable servers only.
    ReadOnly,
}

impl SourceRefusal {
    pub fn unapproved_release(found: &str, approved: &[&str]) -> Self {
        let found = found.chars().filter(|letter| !letter.is_control()).take(MAX_RELEASE_CHARS).collect();
        let approved = approved.iter().map(|release| (*release).to_owned()).collect();
        Self::UnapprovedRelease { found, approved }
    }

    pub fn missing_right(right: &str) -> Self {
        Self::MissingRight { right: right.to_owned() }
    }

    pub fn switched_off(setting: &str) -> Self {
        Self::SwitchedOff { setting: setting.to_owned() }
    }

    pub fn message(&self) -> Message {
        match self {
            Self::UnapprovedRelease { found, approved } => {
                let approved = format::list_or(approved);
                crate::message!("collection.read_refused.release", found = found.as_str(), approved = approved)
            }
            Self::MissingRight { right } => crate::message!("collection.read_refused.right", right = right.as_str()),
            Self::SwitchedOff { setting } => {
                crate::message!("collection.read_refused.switched_off", setting = setting.as_str())
            }
            Self::ReadOnly => crate::message!("collection.read_refused.read_only"),
        }
    }

    pub fn into_error(self) -> Error {
        let error = match self {
            Self::MissingRight { .. } => {
                let class = FailureClass::Database { kind: DatabaseFailure::Permission, code: None };
                Error::new(ErrorCode::PermissionDenied, self.message()).with_class(class)
            }
            Self::UnapprovedRelease { .. } | Self::SwitchedOff { .. } | Self::ReadOnly => {
                Error::new(ErrorCode::Unsupported, self.message())
            }
        };
        error.with_refusal(self)
    }
}

#[cfg(test)]
mod tests;
