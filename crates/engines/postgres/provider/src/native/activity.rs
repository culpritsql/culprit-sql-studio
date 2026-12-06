//! Shared `pg_stat_activity` reader plus PostgreSQL-specific `pg_locks` blocking and SLRU metadata extensions.
use super::metadata::Metadata;
use super::*;
use culprit_model::{ActivityKey, ActivityScopeBasis, GrammarProfile, time::canonical_time};
use culprit_protocol::{
    CollectionBudget, MAX_BLOCKING_LOOKUPS, MAX_BLOCKING_PARTICIPANTS,
    activity::{
        ActivityBlockingStatus, ActivityDetailStatus, ActivityWaitOwner, BlockingClosureStatus, MAX_BLOCKING_DEPTH,
        TransactionWaitOwner,
    },
};
use std::collections::{BTreeMap, BTreeSet};

use culprit_postgres_knowledge::backend_activity as shared;
pub use culprit_postgres_knowledge::family::activity::{
    generation_timestamp, optional_counter, query_for_version, target_query,
};
pub(crate) use shared::selector;
pub(crate) type ActivityFrame = shared::ActivityFrame<Row>;
pub(crate) type ActivityRecord = shared::ActivityRecord<Row>;

pub(crate) mod blocking;
pub(crate) mod transaction_metadata;
pub(crate) use blocking::{BlockingReadOptions, LockProjection, blockers, observe_blocking, unqualified_owner_ids};

pub(crate) fn project(record: &ActivityRecord) -> culprit_protocol::Session {
    shared::project(record, culprit_pgwire_host::helpers::leading_keyword)
}

pub(crate) fn decode_row(row: Row, database_oid: &str) -> Result<ActivityRecord> {
    shared::decode_row(row, database_oid)
}

pub(crate) async fn observe_rows<R: QueryRead>(
    reader: &mut R,
    sql: &str,
    database_oid: &str,
    budget: &CollectionBudget,
) -> Result<ActivityFrame> {
    observe_limited(reader, sql, database_oid, budget.max_snapshot_rows as usize).await
}

async fn observe_limited<R: QueryRead>(
    reader: &mut R,
    sql: &str,
    database_oid: &str,
    limit: usize,
) -> Result<ActivityFrame> {
    shared::observe_complete(database_oid, limit, move |cap| async move { reader.query(sql, cap).await }).await
}

pub(crate) fn query(version: u32, limit: usize) -> String {
    query_for_version(version, limit)
}

pub(crate) async fn observe<R: QueryRead>(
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
    observe_rows(reader, &query(meta.version, budget.max_snapshot_rows as usize + 1), &meta.database_oid, budget).await
}

pub(crate) async fn enrich<R: QueryRead>(
    reader: &mut R,
    frame: &mut ActivityFrame,
    selected: &BTreeSet<ActivityKey>,
    max_sql_bytes: usize,
    include_idle: bool,
    grammar: &GrammarProfile,
) -> Result<ActivityDetailStatus> {
    shared::enrich_for(frame, selected, max_sql_bytes, include_idle, grammar, |sql, limit| async move {
        reader.query(&sql, limit).await
    })
    .await
}
