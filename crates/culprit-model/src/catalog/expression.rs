use crate::{
    Digest, OriginalDigest,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const MAX_CATALOG_EXPRESSION_BYTES: usize = 16 * 1024;

/// A bounded catalog expression retains its native version independently of redacted literals. A partition boundary
/// and a shared copy have no native version.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct CatalogExpression {
    pub native_sha256: Option<OriginalDigest>,
    pub payload: DefinitionPayload,
}
impl CatalogExpression {
    /// Keep a revision witness for an observed definition whose SQL is never collected.
    pub fn version_only(raw: &str) -> Self {
        Self {
            native_sha256: Some(Digest::sha256(raw.as_bytes()).into()),
            payload: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        }
    }

    pub fn sql_for_grammar(raw: &str, grammar: &crate::dialect::GrammarProfile, maximum_bytes: usize) -> Self {
        Self::new(raw, maximum_bytes, |text| DefinitionPayload::expression_with_grammar(text, grammar))
    }
    /// No digest: a boundary is one short value, so its digest would tell it to whoever tries a few.
    pub fn partition_bound_for_grammar(
        raw: &str,
        grammar: &crate::dialect::GrammarProfile,
        maximum_bytes: usize,
    ) -> Self {
        let bound = Self::new(raw, maximum_bytes, |text| DefinitionPayload::partition_bound_for_grammar(text, grammar));
        Self { native_sha256: None, ..bound }
    }
    fn new(raw: &str, maximum_bytes: usize, redact: impl FnOnce(&str) -> DefinitionPayload) -> Self {
        let maximum_bytes = maximum_bytes.min(MAX_CATALOG_EXPRESSION_BYTES);
        if raw.len() > maximum_bytes {
            return Self {
                native_sha256: None,
                payload: DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized },
            };
        }
        Self {
            native_sha256: Some(Digest::sha256(raw.as_bytes()).into()),
            payload: Self::bounded_payload(raw, maximum_bytes, redact),
        }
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
    /// The digest covers the literals too, so whoever guesses one could confirm it. Tells whether there was a digest.
    pub fn hide_native_version(&mut self) -> bool {
        self.native_sha256.take().is_some()
    }
    pub fn is_valid(&self) -> bool {
        self.native_sha256.as_ref().is_none_or(OriginalDigest::can_be_opened)
            && self.payload.is_valid()
            && match &self.payload {
                DefinitionPayload::Available { text, .. } => text.len() <= MAX_CATALOG_EXPRESSION_BYTES,
                DefinitionPayload::Unavailable { .. } => true,
            }
    }
    pub fn redact(&mut self, grammar: &crate::dialect::GrammarProfile) {
        if let DefinitionPayload::Available { text, .. } = &self.payload {
            self.payload = Self::bounded_payload(text, MAX_CATALOG_EXPRESSION_BYTES, |raw| {
                DefinitionPayload::expression_with_grammar(raw, grammar)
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
