use crate::row::{NativeRow, invalid_data, optional_integer, optional_text};
use culprit_model::{
    GrammarProfile, Result,
    catalog::CatalogExpression,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_protocol::CollectionStop;

pub(crate) fn changed(a: &Option<CatalogExpression>, b: &Option<CatalogExpression>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a
            .native_sha256
            .as_ref()
            .zip(b.native_sha256.as_ref())
            .is_some_and(|(a, b)| a.is_valid() && b.is_valid() && a != b),
        _ => a.is_some() != b.is_some(),
    }
}

pub fn require_available(expression: &CatalogExpression) -> Result<()> {
    match &expression.payload {
        DefinitionPayload::Available { .. } => Ok(()),
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized } => {
            Err(CollectionStop::ByteLimit.error())
        }
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted } => {
            Err(super::visibility::unavailable())
        }
        _ => Err(invalid_data()),
    }
}

pub fn decode(
    row: &NativeRow,
    present: bool,
    prefix: &str,
    limit: usize,
    grammar: &GrammarProfile,
) -> Result<Option<CatalogExpression>> {
    decode_using(row, present, prefix, limit, |raw, limit| CatalogExpression::sql_for_grammar(raw, grammar, limit))
}
pub fn decode_using(
    row: &NativeRow,
    present: bool,
    prefix: &str,
    limit: usize,
    make: impl FnOnce(&str, usize) -> CatalogExpression,
) -> Result<Option<CatalogExpression>> {
    let bytes = optional_integer(row, &format!("{prefix}_bytes"))?;
    let raw = optional_text(row, &format!("{prefix}_value"))?;
    sent(present, bytes, raw, limit, make)
}

/// The expression with this text, and with so many bytes as SQL Server counts them.
pub(super) fn sent(
    present: bool,
    bytes: Option<i64>,
    raw: Option<String>,
    limit: usize,
    make: impl FnOnce(&str, usize) -> CatalogExpression,
) -> Result<Option<CatalogExpression>> {
    if !present {
        if bytes.is_some() || raw.is_some() {
            return Err(invalid_data());
        }
        return Ok(None);
    }
    let unavailable =
        |reason| CatalogExpression { native_sha256: None, payload: DefinitionPayload::Unavailable { reason } };
    let value = match (bytes, raw) {
        (Some(bytes), None) if bytes > limit as i64 => unavailable(PayloadUnavailable::Oversized),
        (Some(bytes), Some(raw)) if bytes <= limit as i64 && native_bytes(&raw) == bytes => {
            if raw.len() > limit {
                unavailable(PayloadUnavailable::Oversized)
            } else {
                make(&raw, limit)
            }
        }
        (None, None) => unavailable(PayloadUnavailable::Restricted),
        _ => return Err(invalid_data()),
    };
    Ok(Some(value))
}

/// How long SQL Server calls a text of the type `nvarchar`.
pub(super) fn native_bytes(text: &str) -> i64 {
    text.encode_utf16().count() as i64 * 2
}
