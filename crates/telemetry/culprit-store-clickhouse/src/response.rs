//! A complete typed JSONCompact document is mandatory; HTTP 200 alone cannot prove query success.
use culprit_evidence::analytical::answer::check_answer;
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use culprit_evidence::analytical::read_store::MAX_READ_RESPONSE_BYTES as MAX_RESPONSE_BYTES;
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Column {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
}
pub struct QueryTable {
    pub columns: Vec<Column>,
    pub rows: Vec<Vec<Value>>,
    pub response_bytes: usize,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    meta: Vec<Column>,
    data: Vec<Vec<Value>>,
    rows: usize,
    #[serde(default)]
    rows_before_limit_at_least: Option<u64>,
    #[serde(default)]
    statistics: Option<Value>,
}
pub fn parse(bytes: &[u8], columns: &[Column], row_limit: usize, byte_limit: usize) -> Result<QueryTable> {
    if byte_limit == 0
        || byte_limit > MAX_RESPONSE_BYTES
        || bytes.len() > byte_limit
        || columns.is_empty()
        || columns.len() > 128
        || row_limit == 0
        || row_limit > 10_001
    {
        return Err(DeliveryProblem::Capacity.error());
    }
    let response: Response = serde_json::from_slice(bytes).map_err(|_| unreadable())?;
    let _ = (response.rows_before_limit_at_least, response.statistics);
    if response.rows != response.data.len() || response.data.iter().any(|row| row.len() != response.meta.len()) {
        return Err(unreadable());
    }
    check_answer(named(columns), named(&response.meta), response.data.len(), row_limit)?;
    Ok(QueryTable { columns: response.meta, rows: response.data, response_bytes: bytes.len() })
}
fn named(columns: &[Column]) -> impl Iterator<Item = (&str, &str)> {
    columns.iter().map(|column| (column.name.as_str(), column.kind.as_str()))
}
/// It says nothing about the range that was asked for. A gateway can answer like this during an outage, so the question
/// is asked again as after any failed request.
pub(crate) fn unreadable() -> culprit_model::Error {
    locate_error!(DeliveryProblem::Transport.error(), "delivery.clickhouse.answer_readable")
}
#[cfg(test)]
mod tests;
