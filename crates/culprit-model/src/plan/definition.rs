//! A portable redacted definition and its digest, independent of capture identity.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const REDACTION_VERSION: u32 = 1;
use crate::valid_digest;

pub fn digest(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).iter().map(|byte| format!("{byte:02x}")).collect()
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
#[serde(rename_all = "kebab-case")]
pub enum PayloadUnavailable {
    Missing,
    Restricted,
    Encrypted,
    Oversized,
    RedactionFailed,
    NotCollected,
    SourceUnavailable,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum DefinitionPayload {
    Available {
        #[engine_owners(ignore = "opaque retained text from the enclosing record's admitted source")]
        text: String,
        sha256: String,
        redaction_version: u32,
    },
    Unavailable {
        reason: PayloadUnavailable,
    },
}

impl DefinitionPayload {
    pub fn partition_bound_for_grammar(raw: &str, grammar: &crate::GrammarProfile) -> Self {
        Self::from_redacted_text(crate::sql::redact_partition_bound_for_grammar(raw, grammar))
    }
    /// Redact an observed statement using the admitted grammar of its capture.
    pub fn sql_with_grammar(raw: &str, grammar: &crate::GrammarProfile) -> Self {
        Self::from_redacted_text(crate::sql::redact_sql_with_grammar(raw, grammar))
    }

    pub fn from_redacted_text(text: String) -> Self {
        Self::Available { sha256: digest(text.as_bytes()), text, redaction_version: REDACTION_VERSION }
    }
    pub fn is_valid(&self) -> bool {
        match self {
            Self::Available { text, sha256, redaction_version } => {
                *redaction_version == REDACTION_VERSION && valid_digest(sha256) && *sha256 == digest(text.as_bytes())
            }
            Self::Unavailable { .. } => true,
        }
    }
    pub fn is_available(&self) -> bool {
        matches!(self, Self::Available { .. })
    }
}
