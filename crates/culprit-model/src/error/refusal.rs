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
}

impl SourceRefusal {
    pub fn unapproved_release(found: &str, approved: &[&str]) -> Self {
        let found = found.chars().filter(|letter| !letter.is_control()).take(MAX_RELEASE_CHARS).collect();
        let approved = approved.iter().map(|release| (*release).to_owned()).collect();
        Self::UnapprovedRelease { found, approved }
    }

    pub fn message(&self) -> Message {
        match self {
            Self::UnapprovedRelease { found, approved } => {
                let approved = format::list_or(approved);
                crate::message!("collection.read_refused.release", found = found.as_str(), approved = approved)
            }
        }
    }

    pub fn into_error(self) -> Error {
        let code = match self {
            Self::UnapprovedRelease { .. } => ErrorCode::Unsupported,
        };
        Error::new(code, self.message()).with_refusal(self)
    }
}

#[cfg(test)]
mod tests;
