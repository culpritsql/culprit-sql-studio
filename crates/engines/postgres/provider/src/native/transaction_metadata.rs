//! A generation-bound PostgreSQL cache and retainer read for one selected request.

use crate::{
    native::{
        self, activity as native_activity,
        local_context::{self, Context, SameConnection},
        metadata::{self, Metadata},
    },
    read::{NativeRead, QueryRead},
};
use culprit_model::{
    ActivityKey, Error, ErrorCode, GrammarProfile, NativeIdentity, ObservationBounds, Result,
    identity::BlockingRequestState,
};
use culprit_postgres_knowledge::{
    retention::MAX_TRANSACTION_METADATA_RETAINERS,
    transaction_metadata::{MAX_TRANSACTION_METADATA_BACKENDS, NativeTransactionPoint, TransactionRead},
};
use culprit_protocol::{CollectionBudget, CollectionStop, LocalResourceReadScope, activity::ActivityWaitClass};
use std::collections::BTreeSet;

const MAX_SQL_POOL: usize = 64 * 1024;
#[cfg(test)]
mod tests;

pub struct TransactionSelection<'a> {
    pub execution: &'a LocalResourceReadScope,
    pub key: &'a ActivityKey,
    pub statement: &'a NativeIdentity,
    pub continuation: Option<(&'a str, ActivityWaitClass)>,
}
fn same_request(
    actor: &culprit_postgres_knowledge::backend_activity::BackendPoint,
    key: &ActivityKey,
    statement: &NativeIdentity,
) -> bool {
    actor.key == *key && actor.statement_identity.as_ref() == Some(statement)
}
async fn actor<R: QueryRead>(
    reader: &mut R,
    meta: &Metadata,
    pid: u32,
    budget: &CollectionBudget,
) -> Result<native_activity::ActivityFrame> {
    let mut frame = native_activity::observe_rows(
        reader,
        &native_activity::target_query(true, pid, "'client backend'", ""),
        &meta.database_oid_string(),
        budget,
    )
    .await?;
    native_activity::transaction_metadata::classify(&mut frame);
    Ok(frame)
}
fn current(
    frame: &native_activity::ActivityFrame,
) -> Result<Option<&culprit_postgres_knowledge::backend_activity::BackendPoint>> {
    if frame.records.len() > 1 {
        return Err(native::invalid());
    }
    frame
        .records
        .first()
        .map(|row| row.facts.as_ref().ok_or_else(|| CollectionStop::SourceUnavailable.error()))
        .transpose()
}
pub async fn capture<R: NativeRead>(
    reader: &mut R,
    host: &str,
    port: u16,
    selection: TransactionSelection<'_>,
    budget: &CollectionBudget,
    grammar: &GrammarProfile,
) -> Result<TransactionRead> {
    let TransactionSelection { execution, key, statement, .. } = selection;
    let pid = key.session.id.parse::<u32>().map_err(|_| native::invalid())?;
    let opening_generation = reader.connection_generation();
    let before = Box::new(Box::pin(metadata::activity(reader, host, port)).await?);
    if before.version < 160_000 {
        return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
    }
    if !before.full_visibility {
        return Err(Error::new(ErrorCode::PermissionDenied, culprit_model::t!("collection.invalid_source")));
    }
    let generation = reader.connection_generation().ok_or_else(|| CollectionStop::SourceUnavailable.error())?;
    if opening_generation.is_some_and(|original| original != generation) {
        return Err(CollectionStop::SourceChanged.error());
    }
    let mut held = SameConnection::new(reader, generation);
    let reader = &mut held;
    let owner = Box::new(
        Box::pin(Context::observe(reader, &before)).await?.ok_or_else(|| CollectionStop::SourceUnavailable.error())?,
    );
    {
        let initial = owner.read_context()?;
        if !execution.matches_context(&initial) {
            return Err(CollectionStop::SourceChanged.error());
        }
        if let Some((at, _)) = selection.continuation
            && ObservationBounds::new(at, &initial.observed_from).is_none()
        {
            return Err(CollectionStop::SourceChanged.error());
        }
    }
    let first = Box::pin(actor(reader, &before, pid, budget)).await?;
    let mut point = None;
    if current(&first)?.is_some_and(|actor| {
        same_request(actor, key, statement)
            && selection
                .continuation
                .is_none_or(|(_, class)| actor.wait.as_ref().and_then(|wait| wait.class) == Some(class))
    }) {
        point = Box::pin(observe_point(reader, &before, budget, key, statement, pid, grammar)).await?;
    }
    let completion = Box::pin(local_context::complete(reader, host, port, &before, Some(&owner))).await?;
    let context = completion.context;
    if !completion.full_visibility
        || !execution.matches_context(&context)
        || reader.connection_generation() != Some(generation)
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(TransactionRead { context, point })
}
pub async fn observe_point<R: QueryRead>(
    reader: &mut R,
    meta: &Metadata,
    budget: &CollectionBudget,
    key: &ActivityKey,
    statement: &NativeIdentity,
    pid: u32,
    grammar: &GrammarProfile,
) -> Result<Option<Box<NativeTransactionPoint>>> {
    let limit = (budget.max_snapshot_rows as usize).min(MAX_TRANSACTION_METADATA_BACKENDS);
    let mut reading = native_activity::transaction_metadata::read(reader, meta, pid, limit).await?;
    if !reading.caches.iter().any(|cache| same_request(&cache.actor, key, statement)) {
        return Ok(None);
    }
    let held = &mut *reader;
    let retainers = culprit_postgres_knowledge::retention::read::acquire_retainers(
        meta.version,
        meta.standby,
        (budget.max_snapshot_rows as usize).min(MAX_TRANSACTION_METADATA_RETAINERS),
        |sql, limit| async move { held.query(&sql, limit).await },
    )
    .await?;
    let keys = reading
        .frame
        .records
        .iter()
        .filter_map(|row| row.facts.as_ref())
        .map(|actor| actor.key.clone())
        .collect::<BTreeSet<_>>();
    let pool = (budget.total_bytes as usize / 8).min(budget.page_bytes as usize / 4).min(MAX_SQL_POOL);
    let per_statement = (pool / keys.len().max(1)).min(budget.max_sql_bytes as usize);
    native_activity::enrich(reader, &mut reading.frame, &keys, per_statement, false, grammar).await?;
    native_activity::transaction_metadata::synchronize(&reading.frame, &mut reading.caches)?;
    let end = actor(reader, meta, pid, budget).await?;
    let request_end = match current(&end)? {
        None => BlockingRequestState::Missing,
        Some(actor) if same_request(actor, key, statement) => BlockingRequestState::SameStatement,
        Some(_) => BlockingRequestState::Changed,
    };
    let point = NativeTransactionPoint {
        observed_at: reading.frame.at,
        database_oid: meta.database_oid_string(),
        database: meta.database.database.clone(),
        focus: key.clone(),
        request_end,
        caches: reading.caches,
        cache_rows: reading.native_rows,
        cache_limited: reading.limited,
        slrus: reading.slrus,
        retention: retainers.snapshot,
        retainer_rows: retainers.native_rows,
        retainer_limited: retainers.limited,
    };
    if !point.is_valid() {
        return Err(native::invalid());
    }
    Ok(Some(Box::new(point)))
}

const MAX_QUERIES: u32 = 12;
const MAX_BYTES: u32 = 1024 * 1024;

const STATEMENT_TIMEOUT_MS: u32 = 1000;
const TOTAL_TIMEOUT_MS: u32 = 5000;
pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    let mut budget = requested.clone();
    budget.max_queries = budget.max_queries.min(MAX_QUERIES);
    budget.max_snapshot_rows = budget.max_snapshot_rows.min(MAX_TRANSACTION_METADATA_BACKENDS as u32);
    budget.page_rows = budget.page_rows.min(budget.max_snapshot_rows);
    budget.total_bytes = budget.total_bytes.min(MAX_BYTES);
    budget.page_bytes = budget.page_bytes.min(budget.total_bytes);
    budget.statement_timeout_ms = budget.statement_timeout_ms.min(STATEMENT_TIMEOUT_MS);
    budget.total_timeout_ms = budget.total_timeout_ms.min(TOTAL_TIMEOUT_MS);
    budget
}
