//! A generation-bound PostgreSQL cache and retainer read for one selected request.

use crate::reads::native::{
    self, activity as native_activity,
    local_context::{self, Context, SameConnection},
    metadata::{self, Metadata},
};
use crate::reads::{
    asked_server::{ACTOR_PID, Selected},
    declaration::{DeclaredRecipe, QuestionRead, SINCE_16, TELEMETRY, check_release},
    focused::ReadEndpoint,
};
#[cfg(any(test, feature = "native-test-support"))]
use crate::{
    family::scripted::Answers,
    fixtures::{
        replication_rows::native_row,
        sessions::{self, session},
    },
};
use crate::{
    family::{self, declared::Recipe, rights::ALL_STATS},
    own_scans::DatabaseAnalysis,
    retention::{self, MAX_TRANSACTION_METADATA_RETAINERS},
    transaction_metadata::{
        self, MAX_TRANSACTION_METADATA_BACKENDS, NativeTransactionPoint, POSTGRES_TRANSACTION_METADATA_SOURCE,
        TransactionRead,
    },
};
use culprit_model::{
    ActivityKey, Error, ErrorCode, GrammarProfile, NativeIdentity, ObservationBounds, Result, catalog_key,
    derived_diagnosis::EvidenceUse, identity::BlockingRequestState, message,
};
use culprit_protocol::text_query::QueryRead;
use culprit_protocol::{
    CollectionBudget, CollectionStop, LocalResourceReadScope, RecipePurpose, RetainedPointFamily,
    activity::ActivityWaitClass,
    declared_reads::{Approval, OnStandby, ReadId, Repeats},
    recipes::RecipeSubject,
    saved_scan::ScanUse,
    source_read::{ReadAuthority, ReadPolicy, ReadSource, SameAs},
};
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
fn same_request(actor: &crate::backend_activity::BackendPoint, key: &ActivityKey, statement: &NativeIdentity) -> bool {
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
        &native_activity::actor_query(meta.version, pid, ""),
        &meta.database_oid_string(),
        budget,
    )
    .await?;
    native_activity::transaction_metadata::classify(&mut frame);
    Ok(frame)
}
fn current(frame: &native_activity::ActivityFrame) -> Result<Option<&crate::backend_activity::BackendPoint>> {
    if frame.records.len() > 1 {
        return Err(native::invalid());
    }
    frame
        .records
        .first()
        .map(|row| row.facts.as_ref().ok_or_else(|| CollectionStop::SourceUnavailable.error()))
        .transpose()
}
pub async fn capture<R: QueryRead>(
    reader: &mut R,
    selection: TransactionSelection<'_>,
    endpoint: &ReadEndpoint,
) -> Result<TransactionRead> {
    let ReadEndpoint { host, port, grammar, budget, approved } = endpoint;
    let port = *port;
    let TransactionSelection { execution, key, statement, .. } = selection;
    let pid = key.session.id.parse::<u32>().map_err(|_| native::invalid())?;
    let opening_generation = reader.connection_generation();
    let before = Box::new(Box::pin(metadata::activity(reader, host, port)).await?);
    check_release(approved.clone()?, before.version)?;
    // An older server has no function for this question, so an approval of its own doesn't help.
    check_release(Some(SINCE_16), before.version)?;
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
        if !execution.accepts_answer(&initial, None) {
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
    if !completion.full_visibility {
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
    let retainers = crate::retention::read::acquire_retainers(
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
    let pool = detail_budget(budget);
    let per_statement = (pool / keys.len().max(1)).min(budget.max_sql_bytes as usize);
    native_activity::enrich(reader, &mut reading.frame, &keys, per_statement, grammar).await?;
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

const LIMIT: CollectionBudget = CollectionBudget {
    max_queries: 12,
    max_snapshot_rows: MAX_TRANSACTION_METADATA_BACKENDS as u32,
    page_rows: MAX_TRANSACTION_METADATA_BACKENDS as u32,
    total_bytes: 1024 * 1024,
    page_bytes: 1024 * 1024,
    ..TELEMETRY
};

fn detail_budget(budget: &CollectionBudget) -> usize {
    (budget.total_bytes as usize / 8).min(budget.page_bytes as usize / 4).min(MAX_SQL_POOL)
}

/// Whether the subtransactions of a request, or what keeps them alive, slow it down.
pub struct TransactionMetadata;

impl DeclaredRecipe for TransactionMetadata {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("postgres.transaction-metadata"),
        version: 5,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        repeats: Repeats::WhenAsked,
        approval: Approval::Measured(SINCE_16),
        on_standby: OnStandby::WithoutAPart(catalog_key!("view.transaction_metadata.limit.horizon")),
        sources: &[POSTGRES_TRANSACTION_METADATA_SOURCE],
        limit: LIMIT,
        rights: ALL_STATS,
    };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::Incidents);
    #[cfg(any(test, feature = "native-test-support"))]
    fn recorded(version: u32, standby: bool) -> Answers {
        let covers = serde_json::to_value(retention::read::coverage(standby)).unwrap();
        Answers::default()
            .to(["pg_catalog.pg_stat_get_backend_subxact(bid)"], [session("42", version), session("43", version)])
            .to([") cleanup_holders "], [native_row(retention::RetentionCoverage::SOURCE, "", covers)])
            .or(sessions::selected_with_text(version, &sessions::update()))
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "backend_id": 7, "cached_subxids": 64 })
    }
}

impl QuestionRead for TransactionMetadata {
    const POLICY: ReadPolicy = ReadPolicy {
        order: 3,
        authority: ReadAuthority::Local,
        needs_same: SameAs::Run,
        source: ReadSource::Fixed(POSTGRES_TRANSACTION_METADATA_SOURCE),
        needs_live_episode: true,
        prompt: Some(|| message!("view.transaction_metadata.title")),
        missing_right: None,
        without_answer: |why| message!("view.transaction_metadata.without_answer", why = why),
    };
    const HISTORY: Option<RetainedPointFamily> = Some(RetainedPointFamily::TransactionMetadata);
    fn statements(limit: &CollectionBudget, version: &u32) -> Result<Vec<String>> {
        let Selected { mut statements, .. } = Selected::on(*version)?;
        let rows = limit.max_snapshot_rows as usize;
        let backends = rows.min(MAX_TRANSACTION_METADATA_BACKENDS);
        statements.push(transaction_metadata::query(*version, ACTOR_PID, backends + 1)?);
        let retainers = rows.min(MAX_TRANSACTION_METADATA_RETAINERS);
        for standby in [false, true] {
            statements.push(retention::read::capture_query(*version, standby, retainers + 2)?);
        }
        statements.push(family::activity::detail_query(detail_budget(limit).min(limit.max_sql_bytes as usize)));
        Ok(statements)
    }
}
