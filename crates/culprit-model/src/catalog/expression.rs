use crate::{
    plan::digest,
    plan::{DefinitionPayload, PayloadUnavailable},
    valid_digest,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const MAX_CATALOG_EXPRESSION_BYTES: usize = 16 * 1024;

/// A bounded catalog expression retains its native version independently of redacted literals.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct CatalogExpression {
    pub native_sha256: Option<String>,
    pub payload: DefinitionPayload,
}
impl CatalogExpression {
    pub fn sql_for_grammar(raw: &str, grammar: &crate::dialect::GrammarProfile, maximum_bytes: usize) -> Self {
        Self::new(raw, maximum_bytes, |text| DefinitionPayload::sql_with_grammar(text, grammar))
    }
    pub fn partition_bound_for_grammar(
        raw: &str,
        grammar: &crate::dialect::GrammarProfile,
        maximum_bytes: usize,
    ) -> Self {
        Self::new(raw, maximum_bytes, |text| DefinitionPayload::partition_bound_for_grammar(text, grammar))
    }
    fn new(raw: &str, maximum_bytes: usize, redact: impl FnOnce(&str) -> DefinitionPayload) -> Self {
        let maximum_bytes = maximum_bytes.min(MAX_CATALOG_EXPRESSION_BYTES);
        if raw.len() > maximum_bytes {
            return Self {
                native_sha256: None,
                payload: DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized },
            };
        }
        Self { native_sha256: Some(digest(raw.as_bytes())), payload: Self::bounded_payload(raw, maximum_bytes, redact) }
    }
    fn bounded_payload(
        raw: &str,
        maximum_bytes: usize,
        redact: impl FnOnce(&str) -> DefinitionPayload,
    ) -> DefinitionPayload {
        let payload = redact(raw);
        if matches!(&payload, DefinitionPayload::Available { text, .. } if text.len() > maximum_bytes) {
            DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized }
        } else {
            payload
        }
    }
    pub fn is_valid(&self) -> bool {
        self.native_sha256.as_deref().is_none_or(valid_digest)
            && self.payload.is_valid()
            && match &self.payload {
                DefinitionPayload::Available { text, .. } => {
                    self.native_sha256.is_some() && text.len() <= MAX_CATALOG_EXPRESSION_BYTES
                }
                DefinitionPayload::Unavailable { .. } => true,
            }
    }
    pub fn redact(&mut self, grammar: &crate::dialect::GrammarProfile) {
        if let DefinitionPayload::Available { text, .. } = &self.payload {
            self.payload = Self::bounded_payload(text, MAX_CATALOG_EXPRESSION_BYTES, |raw| {
                DefinitionPayload::sql_with_grammar(raw, grammar)
            });
        }
    }
    pub fn redact_partition_bound(&mut self, grammar: &crate::dialect::GrammarProfile) {
        if let DefinitionPayload::Available { text, .. } = &self.payload {
            self.payload = Self::bounded_payload(text, MAX_CATALOG_EXPRESSION_BYTES, |raw| {
                DefinitionPayload::partition_bound_for_grammar(raw, grammar)
            });
        }
    }
}
