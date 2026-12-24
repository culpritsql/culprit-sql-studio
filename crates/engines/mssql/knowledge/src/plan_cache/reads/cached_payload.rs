//! Shared length probes and native-body decoding. A missing body is explicit; text is never truncated.
use crate::plan_cache::definitions::MssqlCachedPayload;
use crate::query_store::reads::payload::Payload;
use crate::row::{NativeRow, invalid_data, optional_integer};
use culprit_model::Counter;
use culprit_model::Result;
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable, digest};
pub fn columns(expression: &str, bytes_alias: &str, value_alias: &str, limit: &str) -> String {
    let dialect = culprit_mssql_portable::PROFILE.dialect();
    let bytes_alias = dialect.quote(bytes_alias).unwrap_or_else(|_| "…".to_owned());
    let value_alias = dialect.quote(value_alias).unwrap_or_else(|_| "…".to_owned());
    format!(
        "CAST(DATALENGTH({expression}) AS bigint) AS {bytes_alias},CASE WHEN DATALENGTH({expression})<={limit} THEN {expression} END AS {value_alias}"
    )
}

pub fn read(row: &NativeRow, bytes_name: &str, value_name: &str, maximum: usize) -> Result<(Payload, Option<usize>)> {
    let bytes = optional_integer(row, bytes_name)?.map(crate::row::narrow).transpose()?;
    let body = Payload::read_cached(row, value_name, bytes, maximum)?;
    Ok((body, bytes))
}
pub fn from_raw(
    body: Payload,
    bytes: Option<usize>,
    maximum: usize,
    redact: impl FnOnce(&str) -> DefinitionPayload,
) -> Result<MssqlCachedPayload> {
    let native_sha256 = body.text().map(|text| digest(text.as_bytes()));
    let payload = match body {
        Payload::Text(raw) => {
            let payload = redact(&raw);
            if raw.len() > maximum || matches!(&payload,DefinitionPayload::Available {text,..} if text.len()>maximum) {
                DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized }
            } else {
                payload
            }
        }
        Payload::Unavailable(reason) => DefinitionPayload::Unavailable { reason },
    };
    let value = MssqlCachedPayload {
        source_utf16_bytes: bytes.map(|bytes| Counter::new(bytes as u64)),
        native_sha256,
        payload,
    };
    if !value.is_valid() {
        return Err(invalid_data());
    }
    Ok(value)
}

#[cfg(test)]
mod tests;
