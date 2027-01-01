//! Native layouts and exact facts shared by application projections and background export.
pub mod activity;
pub mod catalog;
pub mod error_log;
pub mod instance;
pub mod local_context;
pub mod locks;
pub mod member_log;
pub mod metadata;
pub mod operational;
pub mod replication;
pub mod runtime_distributions;
pub mod scheduled_events;
pub mod session_memory;
pub mod statements;
use crate::{reads::session::QueryRead, reads::session::Rec};
use culprit_model::{Error, Result, i18n::Message};
use culprit_protocol::CollectionStop;

pub fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}
/// A login that lacks a right learns what it needs.
pub(crate) fn with_hint(error: Error, needed: impl FnOnce() -> Message) -> Error {
    if error.is_about_a_right() { error.with_hint(needed()) } else { error }
}
pub fn text(row: &Rec, field: &str) -> Result<String> {
    row.native_text(field)?.filter(|value| !value.is_empty()).ok_or_else(invalid)
}
pub fn integer(row: &Rec, field: &str) -> Result<u64> {
    row.unsigned(field)?.ok_or_else(invalid)
}
pub fn flag(row: &Rec, field: &str) -> Result<bool> {
    match integer(row, field)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(invalid()),
    }
}
pub async fn one<R: QueryRead>(
    reader: &mut R,
    sql: &str,
    parameters: Vec<crate::reads::session::Value>,
) -> Result<Rec> {
    let mut rows = reader.read(sql, parameters, 2).await?;
    if rows.len() != 1 {
        return Err(invalid());
    }
    Ok(rows.remove(0))
}

pub mod group_replication;

pub mod galera;

pub mod settings;
