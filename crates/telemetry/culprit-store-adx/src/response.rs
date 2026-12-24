//! Bounded, non-progressive Query V2 replies. HTTP 200 and primary rows alone never prove completion.
//! https://learn.microsoft.com/kusto/api/rest/response-v2?view=azure-data-explorer
use culprit_evidence::analytical::answer::check_answer;
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeSet;

pub use culprit_evidence::analytical::read_store::MAX_READ_RESPONSE_BYTES as MAX_RESPONSE_BYTES;
const MAX_FRAMES: usize = 16;
const MAX_COLUMNS: usize = 128;
const MAX_AUXILIARY_ROWS: usize = 512;
const MAX_QUERY_ROWS: usize = 10_001;

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub struct Column {
    pub column_name: String,
    pub column_type: String,
}

pub struct QueryTable {
    pub columns: Vec<Column>,
    pub rows: Vec<Vec<Value>>,
    pub response_bytes: usize,
}

#[derive(Deserialize)]
#[serde(tag = "FrameType")]
enum Frame {
    #[serde(rename = "DataSetHeader", rename_all = "PascalCase")]
    Header { version: String, is_progressive: bool },
    #[serde(rename = "DataTable", rename_all = "PascalCase")]
    Table { table_id: u64, table_kind: String, columns: Vec<Column>, rows: Vec<Vec<Value>> },
    #[serde(rename = "DataSetCompletion", rename_all = "PascalCase")]
    Completion { has_errors: bool, cancelled: bool, one_api_errors: Option<Vec<Value>> },
}

pub fn parse(bytes: &[u8], expected: &[Column], row_limit: usize, byte_limit: usize) -> Result<QueryTable> {
    if byte_limit == 0
        || byte_limit > MAX_RESPONSE_BYTES
        || bytes.len() > byte_limit
        || row_limit == 0
        || row_limit > MAX_QUERY_ROWS
        || expected.is_empty()
        || expected.len() > MAX_COLUMNS
    {
        return Err(DeliveryProblem::Capacity.error());
    }
    let frames: Vec<Frame> = serde_json::from_slice(bytes).map_err(|_| unreadable())?;
    if frames.len() < 3 || frames.len() > MAX_FRAMES {
        return Err(unreadable());
    }
    validate_boundaries(&frames)?;
    let mut ids = BTreeSet::new();
    let mut primary = None;
    let mut auxiliary_rows = 0;
    let frame_count = frames.len();
    for frame in frames.into_iter().skip(1).take(frame_count - 2) {
        let Frame::Table { table_id, table_kind, columns, rows } = frame else {
            return Err(unreadable());
        };
        if !ids.insert(table_id) {
            return Err(unreadable());
        }
        validate_table(&columns, &rows)?;
        if table_kind == "PrimaryResult" {
            if primary.is_some() {
                return Err(unreadable());
            }
            check_answer(named(expected), named(&columns), rows.len(), row_limit)?;
            primary = Some(QueryTable { columns, rows, response_bytes: bytes.len() });
        } else {
            auxiliary_rows += rows.len();
            if auxiliary_rows > MAX_AUXILIARY_ROWS {
                return Err(DeliveryProblem::Capacity.error());
            }
        }
    }
    primary.ok_or_else(unreadable)
}
fn named(columns: &[Column]) -> impl Iterator<Item = (&str, &str)> {
    columns.iter().map(|column| (column.column_name.as_str(), column.column_type.as_str()))
}
fn validate_boundaries(frames: &[Frame]) -> Result<()> {
    match &frames[0] {
        Frame::Header { version, is_progressive: false } if version == "v2.0" => (),
        _ => return Err(unreadable()),
    }
    match frames.last() {
        Some(Frame::Completion { has_errors: false, cancelled: false, one_api_errors })
            if one_api_errors.as_ref().is_none_or(Vec::is_empty) =>
        {
            Ok(())
        }
        _ => Err(unreadable()),
    }
}
fn validate_table(columns: &[Column], rows: &[Vec<Value>]) -> Result<()> {
    if columns.is_empty() || columns.len() > MAX_COLUMNS {
        return Err(DeliveryProblem::Capacity.error());
    }
    let mut names = BTreeSet::new();
    if columns.iter().any(|column| {
        column.column_name.is_empty()
            || column.column_name.len() > 256
            || column.column_type.is_empty()
            || column.column_type.len() > 32
            || !names.insert(&column.column_name)
    }) || rows.iter().any(|row| row.len() != columns.len())
    {
        return Err(unreadable());
    }
    Ok(())
}
/// It says nothing about the range that was asked for. A gateway can answer like this during an outage, so the question
/// is asked again as after any failed request.
pub(crate) fn unreadable() -> culprit_model::Error {
    locate_error!(DeliveryProblem::Transport.error(), "delivery.adx.answer_readable")
}

#[cfg(test)]
mod tests;
