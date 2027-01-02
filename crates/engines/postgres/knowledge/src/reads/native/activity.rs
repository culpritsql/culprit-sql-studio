//! Shared `pg_stat_activity` reader plus PostgreSQL-specific `pg_locks` blocking and SLRU metadata extensions.
use super::metadata::Metadata;
use super::*;
use culprit_model::{ActivityKey, ActivityScopeBasis, GrammarProfile, UtcInstant, time::canonical_time};
use culprit_protocol::{
    CollectionBudget, MAX_BLOCKING_LOOKUPS,
    activity::{
        ActivityBlockingStatus, ActivityDetailStatus, ActivityWaitOwner, BlockingClosureStatus, MAX_BLOCKING_DEPTH,
    },
};
use std::collections::{BTreeMap, BTreeSet};

use crate::backend_activity as shared;
#[cfg(test)]
pub use crate::family::activity::generation_timestamp;
pub use crate::family::activity::{optional_counter, target_query};
pub use shared::selector;
pub type ActivityFrame = shared::ActivityFrame<Row>;
pub type ActivityRecord = shared::ActivityRecord<Row>;

pub mod blocking;
pub mod transaction_metadata;
pub use blocking::{BlockingReadOptions, BlockingWalk, name_locks, name_prepared, observe_blocking, unresolved_owners};

/// The commands of PostgreSQL. `pg_stat_activity` gives the application's text, whose first word can be anything.
const COMMANDS: &[&str] = &[
    "ABORT",
    "ALTER",
    "ANALYZE",
    "BEGIN",
    "CALL",
    "CHECKPOINT",
    "CLOSE",
    "CLUSTER",
    "COMMENT",
    "COMMIT",
    "COPY",
    "CREATE",
    "DEALLOCATE",
    "DECLARE",
    "DELETE",
    "DISCARD",
    "DO",
    "DROP",
    "END",
    "EXECUTE",
    "EXPLAIN",
    "FETCH",
    "GRANT",
    "IMPORT",
    "INSERT",
    "LISTEN",
    "LOAD",
    "LOCK",
    "MERGE",
    "MOVE",
    "NOTIFY",
    "PREPARE",
    "REASSIGN",
    "REFRESH",
    "REINDEX",
    "RELEASE",
    "RESET",
    "REVOKE",
    "ROLLBACK",
    "SAVEPOINT",
    "SECURITY",
    "SELECT",
    "SET",
    "SHOW",
    "START",
    "TABLE",
    "TRUNCATE",
    "UNLISTEN",
    "UPDATE",
    "VACUUM",
    "VALUES",
    "WITH",
];

/// The command a statement starts with.
fn command(statement: &str) -> Option<String> {
    let word = culprit_model::sql::leading_keyword(statement)?.to_ascii_uppercase();
    COMMANDS.contains(&word.as_str()).then_some(word)
}

pub fn project(record: &ActivityRecord) -> culprit_protocol::Session {
    shared::project(record, command)
}

pub fn decode_row(row: Row, database_oid: &str) -> Result<ActivityRecord> {
    shared::decode_row(row, database_oid)
}

pub async fn observe_rows<R: QueryRead>(
    reader: &mut R,
    sql: &str,
    database_oid: &str,
    budget: &CollectionBudget,
) -> Result<ActivityFrame> {
    observe_limited(reader, sql, database_oid, budget.max_snapshot_rows as usize).await
}

pub async fn observe_limited<R: QueryRead>(
    reader: &mut R,
    sql: &str,
    database_oid: &str,
    limit: usize,
) -> Result<ActivityFrame> {
    shared::observe(database_oid, limit, move |cap| async move { reader.query(sql, cap).await }).await
}

pub async fn observe_limited_array<R: QueryRead>(
    reader: &mut R,
    sql: &str,
    values: culprit_protocol::text_query::ArrayParameter,
    database_oid: &str,
    limit: usize,
) -> Result<ActivityFrame> {
    shared::observe(database_oid, limit, move |cap| async move { reader.query_array_rows(sql, values, cap).await })
        .await
}

/// The actor selector shared by the focused readers and the declared safety templates.
pub(crate) fn actor_query(version: u32, pid: u32, extra: &str) -> String {
    target_query(shared::view_columns(version), pid, "'client backend'", extra)
}

/// The one session with this number, for a question or an action about it. If the answer says two things about it, nobody
/// knows which session it is, so the whole answer is refused.
pub async fn observe_actor<R: QueryRead>(
    reader: &mut R,
    meta: &Metadata,
    pid: u32,
    budget: &CollectionBudget,
) -> Result<ActivityFrame> {
    let sql = actor_query(meta.version, pid, "");
    let frame = observe_rows(reader, &sql, &meta.database_oid_string(), budget).await?;
    if frame.unfit.is_empty() { Ok(frame) } else { Err(invalid()) }
}

pub fn query(version: u32, limit: usize) -> String {
    shared::poll_sql(version, limit)
}

pub async fn observe<R: QueryRead>(
    reader: &mut R,
    meta: &Metadata,
    budget: &CollectionBudget,
) -> Result<ActivityFrame> {
    if meta.version < 120_000 {
        return Err(culprit_model::Error::new(
            culprit_model::ErrorCode::Unsupported,
            culprit_model::t!("collection.unsupported"),
        ));
    }
    observe_rows(
        reader,
        &query(meta.version, budget.max_snapshot_rows as usize + 1),
        &meta.database_oid.to_string(),
        budget,
    )
    .await
}

pub async fn enrich<R: QueryRead>(
    reader: &mut R,
    frame: &mut ActivityFrame,
    selected: &BTreeSet<ActivityKey>,
    max_sql_bytes: usize,
    grammar: &GrammarProfile,
) -> Result<ActivityDetailStatus> {
    shared::enrich_for(frame, selected, max_sql_bytes, grammar, |sql, params, limit| async move {
        reader.query_array_rows(&sql, culprit_protocol::text_query::ArrayParameter::Text(params), limit).await
    })
    .await
}
