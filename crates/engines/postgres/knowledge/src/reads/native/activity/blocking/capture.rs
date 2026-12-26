//! A focused original request selects exactly one bounded closure on its held PostgreSQL session.
use crate::backend_activity::{BLOCKING_SOURCE as SOURCE, BlockingRead};
use crate::family::rights::ALL_STATS;
use crate::reads::native::{
    self, activity as native_activity,
    local_context::{self, Context},
    metadata::{self, Metadata},
};
use crate::reads::recipes::{Releases, TELEMETRY, check_release};
use culprit_model::{
    Error, ErrorCode, GrammarProfile, MeasurementScope, Result, SourceFailure, StateSourceCoverage,
    identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership},
    time::canonical_time,
};
use culprit_protocol::MAX_BLOCKING_PARTICIPANTS;
use culprit_protocol::text_query::QueryRead;
use culprit_protocol::text_query::ReadBinding;
use culprit_protocol::{
    CollectionBudget, CollectionStop, MAX_BLOCKING_LOOKUPS, NativeReadContext, SourcePartition,
    activity::{
        ActivityBlockingStatus, ActivityFrame, ActivityPopulation, ActivitySnapshotDescription,
        BlockingClosureDescription, BlockingClosureStatus, MAX_BLOCKING_DEPTH,
    },
    request_work::{FocusedRequestOutcome, RequestOrigin},
};
use std::collections::BTreeSet;

const MAX_BLOCKING_SQL_BYTES: usize = 64 * 1024;
pub struct BlockingSelection<'a> {
    pub origin: RequestOrigin<'a>,
    pub original_database_oid: Option<&'a str>,
    pub budget: &'a CollectionBudget,
    pub grammar: &'a GrammarProfile,
}
pub async fn capture<R: culprit_protocol::text_query::MeteredQuery>(
    reader: &mut R,
    host: &str,
    port: u16,
    selection: BlockingSelection<'_>,
    profile: Option<&dyn ReadBinding>,
    approved: Result<Option<Releases>>,
) -> Result<BlockingRead> {
    if let Some(profile) = profile {
        profile.ensure_active()?;
    }
    let BlockingSelection { origin: focus, original_database_oid, budget, grammar } = selection;
    let pid = pid(&focus.actor.session.id)?;
    let before = metadata::activity(reader, host, port).await?;
    check_release(approved?, before.version)?;
    if before.version < 120_000 {
        return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
    }
    let owner = Context::observe(reader, &before).await?;
    let initial = match &owner {
        Some(owner) => owner.read_context()?,
        None => local_context::unknown(&before, &before.at)?,
    };
    validate_original(focus, &initial)?;
    if let Some(profile) = profile {
        profile.bind_native(&initial, reader.connection_generation())?;
    }
    let mut frame = actor(reader, &before, pid, budget).await?;
    let current = visible_actor(&frame)?;
    let binding = binding(focus, &initial, current);
    let mut membership = FocusedRequestMembership::NotObserved;
    let mut status = BlockingClosureStatus::NotRead;
    let mut request_end = BlockingRequestState::NotRead;
    let mut maintenance_progress = None;
    if current.is_some_and(|row| same_request(row, focus)) {
        membership = FocusedRequestMembership::Observed;
        if current.is_some_and(|row| row.waiting_on_lock == Some(true)) {
            let walk = native_activity::observe_blocking(
                reader,
                &mut frame,
                native_activity::BlockingReadOptions {
                    minimum_request_age_ms: 0,
                    version: before.version,
                    database_oid: &before.database_oid,
                    max_snapshot_rows: budget.max_snapshot_rows as usize,
                },
            )
            .await?;
            status = walk.status;
            if status == BlockingClosureStatus::Observed
                && super::relation_locks::read(reader, &mut frame, before.version, &walk.asked).await?
            {
                status = BlockingClosureStatus::LockEvidenceLimit;
            }
        } else {
            for row in &mut frame.records {
                if let Some(facts) = &mut row.facts {
                    facts.blocking_status = ActivityBlockingStatus::Unknown;
                }
            }
        }
        let keys = frame.observations().into_iter().map(|row| row.key).collect::<BTreeSet<_>>();
        let pool = detail_budget(budget);
        let per_statement = (pool / keys.len().max(1)).min(budget.max_sql_bytes as usize);
        native_activity::enrich(reader, &mut frame, &keys, per_statement, grammar).await?;
        let end = actor(reader, &before, pid, budget).await?;
        request_end = match visible_actor(&end)? {
            None => BlockingRequestState::Missing,
            Some(row) if same_request(row, focus) => {
                if binding == FocusedRequestBinding::Matched {
                    maintenance_progress = crate::reads::progress::read_wait(
                        reader,
                        &before.database_oid_string(),
                        original_database_oid,
                        &row.key,
                        row.wait.as_ref().and_then(|wait| wait.native_type.as_deref()),
                        budget,
                    )
                    .await?;
                }
                BlockingRequestState::SameStatement
            }
            Some(_) => BlockingRequestState::Changed,
        };
    }
    let completion = local_context::complete(reader, host, port, &before, owner.as_ref()).await?;
    let context = completion.context;
    if let Some(profile) = profile {
        profile.verify_final(&context, reader.connection_generation())?;
    }
    let observations = if membership == FocusedRequestMembership::Observed { frame.observations() } else { vec![] };
    let count = observations.len().try_into().map_err(|_| native::invalid())?;
    let mut coverage = StateSourceCoverage::observed(SOURCE.into(), count, false);
    if !completion.full_visibility {
        coverage = coverage.with_failure(Some(SourceFailure::missing(ALL_STATS)));
    }
    if status.is_limited() {
        coverage.stopped = Some(CollectionStop::RowLimit);
    }
    let snapshot = ActivitySnapshotDescription {
        epoch: Some(before.activity_epoch()),
        database_writable: context.database_writable,
        observed_from: context.observed_from.clone(),
        observed_until: context.observed_until.clone(),
        at: canonical_time(&frame.at)?,
        scope: MeasurementScope::Database,
        population: ActivityPopulation::ActiveRequestsOpenTransactionsAndBlockers,
        native_rows: count,
        counted: Default::default(),
        observations: count,
        coverage,
    };
    Ok(BlockingRead {
        answers: Vec::new(),
        missing: Vec::new(),
        frame: ActivityFrame { context, snapshot, rows: observations },
        outcome: FocusedRequestOutcome { binding, membership },
        request_end,
        closure: BlockingClosureDescription {
            status,
            max_lookups: MAX_BLOCKING_LOOKUPS,
            max_depth: MAX_BLOCKING_DEPTH,
            max_participants: budget.max_snapshot_rows,
        },
        detail: maintenance_progress,
    })
}
pub fn pid(value: &str) -> Result<u32> {
    value
        .parse::<u32>()
        .ok()
        .filter(|pid| *pid > 0 && *pid <= i32::MAX as u32 && pid.to_string() == value)
        .ok_or_else(native::invalid)
}
fn validate_original(focus: RequestOrigin<'_>, current: &NativeReadContext) -> Result<()> {
    if focus.scope_changed(current) {
        return Err(CollectionStop::SourceChanged.error());
    }
    if matches!(focus.partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) })
        && !focus.matches_scope(current)
    {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    Ok(())
}
fn same_request(row: &crate::backend_activity::BackendPoint, focus: RequestOrigin<'_>) -> bool {
    &row.key == focus.actor && row.statement_identity.as_ref() == focus.statement_identity
}
fn binding(
    focus: RequestOrigin<'_>,
    current: &NativeReadContext,
    actor: Option<&crate::backend_activity::BackendPoint>,
) -> FocusedRequestBinding {
    if !focus.matches_scope(current) {
        return FocusedRequestBinding::UnverifiedOriginalScope;
    }
    match actor {
        None => FocusedRequestBinding::ParticipantMissing,
        Some(row) if same_request(row, focus) => FocusedRequestBinding::Matched,
        Some(_) => FocusedRequestBinding::ParticipantChanged,
    }
}
async fn actor<R: QueryRead>(
    reader: &mut R,
    meta: &Metadata,
    pid: u32,
    budget: &CollectionBudget,
) -> Result<native_activity::ActivityFrame> {
    native_activity::observe_rows(
        reader,
        &native_activity::actor_query(meta.version, pid, ""),
        &meta.database_oid_string(),
        budget,
    )
    .await
}
fn visible_actor(frame: &native_activity::ActivityFrame) -> Result<Option<&crate::backend_activity::BackendPoint>> {
    frame
        .records
        .first()
        .map(|row| {
            row.facts
                .as_ref()
                .ok_or_else(|| Error::new(ErrorCode::PermissionDenied, culprit_model::t!("collection.invalid_source")))
        })
        .transpose()
}

/// The session's own setup, two database and member bounds, two actor reads, eight paired closure reads, the
/// locks and the selected SQL.
pub(in crate::reads) const LIMIT: CollectionBudget = CollectionBudget {
    max_queries: 25,
    max_snapshot_rows: MAX_BLOCKING_PARTICIPANTS,
    page_rows: MAX_BLOCKING_PARTICIPANTS,
    total_bytes: 1024 * 1024,
    page_bytes: 1024 * 1024,
    ..TELEMETRY
};

pub(crate) fn detail_budget(budget: &CollectionBudget) -> usize {
    (budget.total_bytes as usize / 8).min(MAX_BLOCKING_SQL_BYTES)
}
