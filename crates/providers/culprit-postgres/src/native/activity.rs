//! Shared `pg_stat_activity` reader plus PostgreSQL-specific `pg_locks` blocking and SLRU metadata extensions.
use super::metadata::Metadata;
use super::*;
use culprit_core::{dialect::GrammarProfile, telemetry::*};
use std::collections::{BTreeMap, BTreeSet};

pub use culprit_pgwire::activity::*;
pub use culprit_postgres_knowledge::family::activity::{metadata_query, query_for_version, target_query};

mod blocking;
pub(crate) use blocking::recovery_lock_projection;
pub(crate) mod transaction_metadata;
pub(crate) use blocking::{BlockingReadOptions, LockProjection, blockers, observe_blocking, unqualified_owner_ids};

pub(crate) fn query(version: u32, limit: usize) -> String {
    query_for_version(version, limit)
}

pub(crate) async fn observe<R: QueryRead>(
    reader: &mut R,
    meta: &Metadata,
    budget: &CollectionBudget,
) -> Result<ActivityFrame> {
    if meta.version < 120_000 {
        return Err(culprit_core::Error::new(
            culprit_core::ErrorCode::Unsupported,
            culprit_core::t!("collection.unsupported"),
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
    enrich_for(reader, frame, selected, max_sql_bytes, include_idle, grammar).await
}
