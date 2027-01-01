//! A focused original request selects exactly one bounded closure on its held PostgreSQL session.
use crate::backend_activity::{self, BLOCKING_SOURCE as SOURCE, BlockingRead};
use crate::family::{self, declared::Recipe, rights::ALL_STATS, session::parts::Parts};
use crate::own_scans::DatabaseAnalysis;
use crate::reads::native::{
    self, activity as native_activity,
    local_context::{self, Context},
    metadata::{self, Metadata},
};
use crate::reads::{
    asked_server::{ACTOR_PID, Selected},
    declaration::{DeclaredRecipe, Fills, OwnRead, TELEMETRY, check_release},
    progress,
};
#[cfg(any(test, feature = "native-test-support"))]
use crate::{family::scripted::Answers, fixtures::sessions};
use crate::{maintenance_progress, prepared_transactions, relation_locks};
use culprit_model::{
    Error, ErrorCode, GrammarProfile, MeasurementScope, Result, SourceFailure, StateSourceCoverage, UtcInstant,
    coverage::WhyPartial,
    derived_diagnosis::EvidenceUse,
    identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership},
    releases::Releases,
    time::canonical_time,
};
use culprit_protocol::MAX_BLOCKING_PARTICIPANTS;
use culprit_protocol::text_query::QueryRead;
use culprit_protocol::text_query::ReadBinding;
use culprit_protocol::{
    CollectionBudget, CollectionStop, MAX_BLOCKING_LOOKUPS, NativeReadContext, RecipePurpose, SourcePartition,
    activity::{
        ActivityBlockingStatus, ActivityFrame, ActivityPopulation, ActivitySnapshotDescription, AnswerPart,
        BlockingClosureDescription, BlockingClosureStatus, MAX_BLOCKING_DEPTH,
    },
    declared_reads::{Approval, OnStandby, ReadId, Repeats},
    recipes::RecipeSubject,
    request_work::{FocusedRequestOutcome, RequestOrigin},
    saved_scan::ScanUse,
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
    let is_there = current.is_some_and(|row| same_request(row, focus));
    let waits = is_there && current.is_some_and(|row| row.waiting_on_lock == Some(true));
    let mut status = BlockingClosureStatus::NotRead;
    let mut asked = BTreeSet::new();
    let mut left_out = 0;
    let mut end = None;
    if waits {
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
        (status, asked, left_out) = (walk.status, walk.asked, walk.left_out);
    } else if is_there {
        for row in &mut frame.records {
            if let Some(facts) = &mut row.facts {
                facts.blocking_status = ActivityBlockingStatus::Unknown;
            }
        }
    }
    if is_there {
        end = Some(actor(reader, &before, pid, budget).await?);
    }
    let last = end.as_ref().map(visible_actor).transpose()?;
    let request_end = match last {
        None => BlockingRequestState::NotRead,
        Some(None) => BlockingRequestState::Missing,
        Some(Some(row)) if same_request(row, focus) => BlockingRequestState::SameStatement,
        Some(Some(_)) => BlockingRequestState::Changed,
    };
    let completion = local_context::complete(reader, host, port, &before, owner.as_ref()).await?;
    let mut context = completion.context;
    if let Some(profile) = profile {
        profile.verify_final(&context, reader.connection_generation())?;
    }
    // Who waits for whom is complete and checked from here on. Everything after it only adds a part.
    let mut parts = Parts::default();
    let mut maintenance_progress = None;
    if status == BlockingClosureStatus::Observed {
        let locks = super::relation_locks::read(reader, &mut frame, before.version, &asked);
        if parts.ask(AnswerPart::Locks, locks).await? == Some(true) {
            status = BlockingClosureStatus::LockEvidenceLimit;
        }
    }
    if waits {
        native_activity::name_prepared(reader, &mut frame, &mut parts).await?;
    }
    if is_there {
        let keys = frame.observations().into_iter().map(|row| row.key).collect::<BTreeSet<_>>();
        let per_statement = (detail_budget(budget) / keys.len().max(1)).min(budget.max_sql_bytes as usize);
        let texts = native_activity::enrich(reader, &mut frame, &keys, per_statement, grammar);
        parts.ask(AnswerPart::Statements, texts).await?;
    }
    let database_oid = before.database_oid_string();
    if let Some(Some(row)) = last
        && request_end == BlockingRequestState::SameStatement
        && binding == FocusedRequestBinding::Matched
        && progress::can_be_maintenance(
            &database_oid,
            original_database_oid,
            row.wait.as_ref().and_then(|wait| wait.native_type.as_deref()),
        )
    {
        let progress = progress::read_wait(reader, &database_oid, &row.key, budget);
        maintenance_progress = parts.ask(AnswerPart::Progress, progress).await?.flatten();
    }
    if let Some(profile) = profile {
        profile.ensure_active()?;
    }
    let locks = frame.locks.iter().filter_map(|lock| Some(&lock.native.as_ref()?.observed_at));
    for at in locks.chain(maintenance_progress.iter().map(|progress| &progress.observed_at)) {
        if UtcInstant::parse(at)? > UtcInstant::parse(&context.observed_until)? {
            context.observed_until.clone_from(at);
        }
    }
    let membership = if is_there { FocusedRequestMembership::Observed } else { FocusedRequestMembership::NotObserved };
    let observations = if membership == FocusedRequestMembership::Observed { frame.observations() } else { vec![] };
    let count = observations.len().try_into().map_err(|_| native::invalid())?;
    let why = if is_there { WhyPartial::OnlyAsked } else { WhyPartial::RequestsGone };
    let mut coverage = StateSourceCoverage::partial(SOURCE.into(), count, why);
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
        missing: parts.into_missing(),
        frame: ActivityFrame { context, snapshot, rows: observations },
        outcome: FocusedRequestOutcome { binding, membership },
        request_end,
        closure: BlockingClosureDescription {
            status,
            max_lookups: MAX_BLOCKING_LOOKUPS,
            max_depth: MAX_BLOCKING_DEPTH,
            max_participants: budget.max_snapshot_rows,
            missing: u32::try_from(left_out).ok().filter(|missing| *missing > 0),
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
/// locks, the selected SQL and the progress of maintenance. One more names the prepared transactions, and only if a chain
/// ends with one.
const LIMIT: CollectionBudget = CollectionBudget {
    max_queries: 27,
    max_snapshot_rows: MAX_BLOCKING_PARTICIPANTS,
    page_rows: MAX_BLOCKING_PARTICIPANTS,
    total_bytes: 1024 * 1024,
    page_bytes: 1024 * 1024,
    ..TELEMETRY
};

fn detail_budget(budget: &CollectionBudget) -> usize {
    (budget.total_bytes as usize / 8).min(MAX_BLOCKING_SQL_BYTES)
}

/// Who is in the way of one request, and who is in their way.
pub struct Blocking;

impl DeclaredRecipe for Blocking {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("postgres.blocking"),
        version: 9,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        repeats: Repeats::WhenAsked,
        approval: Approval::Measured(Releases::Every),
        on_standby: OnStandby::Answers,
        sources: &[SOURCE],
        limit: LIMIT,
        rights: ALL_STATS,
    };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::Incidents);
    #[cfg(any(test, feature = "native-test-support"))]
    fn recorded(version: u32, _: bool) -> Answers {
        sessions::blocking(version)
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "resource": "virtualxid", "session": "42", "mode": "ShareLock" })
    }
}

impl OwnRead for Blocking {
    const FILLS: Fills = Fills::Activity;
    fn statements(limit: &CollectionBudget, version: &u32) -> Result<Vec<String>> {
        let Selected { mut statements, database, actor } = Selected::on(*version)?;
        statements.extend([
            backend_activity::blocking_edges_sql(),
            backend_activity::blocking_owner_context_sql(*version, &[ACTOR_PID].into()),
            prepared_transactions::holders_sql(),
        ]);
        if *version >= native_activity::blocking::MIN_LOCK_VERSION {
            statements.push(relation_locks::focused_locks_sql());
        }
        statements.extend([
            family::activity::detail_query(detail_budget(limit).min(limit.max_sql_bytes as usize)),
            maintenance_progress::index_progress_sql(&database, &actor)?.sql,
        ]);
        Ok(statements)
    }
}
