//! Same normal enrollment/controller/Gold path, supplied by nonce-owned native MySQL/MariaDB actors.

use super::{
    native_support::{
        archive, clock, configured_workspace, default_period, history,
        idle_holder::{IdleHolder, KnownOfHolder},
        synthesis, told,
    },
    opens_by_itself::NOT_SCHEDULED,
    *,
};
use culprit_check_kit::incident_limit::WaitLimit;
use culprit_model::{
    Counter,
    identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership},
    plan::DefinitionPayload,
};
use culprit_mysql_knowledge::{
    blocking_capture::MAX_NATIVE_DEPTH,
    reads::{
        capture::recipes::DECLARED,
        native::metadata::{CLOSING_IDENTITY_QUERIES, IDENTITY_QUERIES},
        session::{QUERIES_WITH_VALUES, SESSION_SETUP_QUERIES},
    },
};
use culprit_mysql_provider::native_test_support::{self as owned, BlockingFixture};
use culprit_native_collector::collector::{
    fleet::{FleetJournal, FleetRunner},
    outbox::DiagnosticInput,
};
use culprit_protocol::{
    ActivityWaitOwner, CollectionBudget, CollectionStatus, CollectionSubject, DiagnosticEvidenceRef,
    DiagnosticLifecycle, FleetCollectionEvent, OutboxLimits, activity::PreviousRequest,
};
use std::{collections::BTreeSet, path::Path, time::Duration};

const CONNECTION: &str = "owned-builtin-mysql";
/// Whoever has waited for this long is worth an incident.
const TRIGGER_LIMIT: Duration = Duration::from_millis(WaitLimit::WAIT.lasts_ms);
mod row_owners;
mod settings;
#[derive(Clone, Copy, PartialEq, Eq)]
enum Completion {
    Focused,
    /// The victim waits for a row that an idle session changed, and not for the definition of a table.
    RowLock,
    DefaultCadenceRecovery,
}
impl Completion {
    /// InnoDB dates a row wait. ALTER TABLE may work before waiting, so it takes a second sighting.
    fn trigger_poll(self) -> usize {
        match self {
            Self::RowLock => 1,
            Self::Focused | Self::DefaultCadenceRecovery => 2,
        }
    }

    /// Activity and deadlock history are both due again after a minute, in either order.
    fn most_captures(self) -> usize {
        let recovery = usize::from(self == Self::DefaultCadenceRecovery);
        first_captures() + 2 * (self.trigger_poll() - 1 + recovery)
    }
}
/// What the standard schedule reads from one database: each read that is declared for it, except those that are listed with
/// the reason why nobody has approved them yet. So a read that drops out of the schedule is missed here.
fn baselines() -> BTreeSet<String> {
    let mysql = crate::registry::registration(culprit_mysql_knowledge::ID).unwrap();
    let waits =
        |id: &str| NOT_SCHEDULED.iter().any(|(engine, read, ..)| *engine == culprit_mysql_knowledge::ID && *read == id);
    let declared = mysql.telemetry_recipes().iter();
    let scheduled = declared.filter(|recipe| recipe.is_scheduled_for(&CollectionSubject::Database));
    scheduled.map(|recipe| recipe.id.clone()).filter(|id| !waits(id)).collect()
}
/// Each of them once, and the one question about the wait.
fn first_captures() -> usize {
    baselines().len() + 1
}
/// Each of them has had one turn, and nothing else has.
fn assert_each_read_once<'a>(read: impl IntoIterator<Item = &'a str>) {
    let mut read: Vec<_> = read.into_iter().map(str::to_owned).collect();
    read.sort_unstable();
    assert_eq!(read, Vec::from_iter(baselines()));
}
/// Only the other urgent poll may run between the triggering sample and its one question.
fn assert_prompt_question<'a>(schedules: impl Iterator<Item = &'a str>) {
    let read = schedules.collect::<Vec<_>>();
    assert!(
        matches!(
            read.as_slice(),
            ["mysql.activity", "mysql.blocking", ..]
                | ["mysql.activity", "mysql.deadlock-history", "mysql.blocking", ..]
        ),
        "{read:?}"
    );
    assert_eq!(read.iter().filter(|&&id| id == "mysql.blocking").count(), 1, "{read:?}");
}
/// Every background source gets one turn. Only the two one-minute polls may repeat, also before the last source had its
/// turn: nobody waits here for the next read, but a busy machine can need a minute for them.
fn assert_baselines<'a>(schedules: impl Iterator<Item = &'a str>, completion: Completion) {
    let mut without_a_turn = baselines();
    let mut repeated: Vec<_> = schedules.filter(|&id| id != "mysql.blocking" && !without_a_turn.remove(id)).collect();
    assert!(without_a_turn.is_empty(), "{without_a_turn:?}");
    repeated.sort_unstable();
    let polls = matches!(repeated.as_slice(), ["mysql.activity"] | ["mysql.activity", "mysql.deadlock-history"]);
    assert!(polls || (completion == Completion::RowLock && repeated.is_empty()), "{repeated:?}");
}
/// The most queries a scheduled read may send, with its setup.
fn query_limit(schedule: &str) -> u32 {
    let read = DECLARED.iter().find(|read| read.id == schedule).expect("a declared read");
    read.bounded(&CollectionBudget::default()).max_queries
}
/// What each of these reads asks beside its own questions: the setup of the session, and which server answers at both ends.
const CONTEXT: u32 = SESSION_SETUP_QUERIES + IDENTITY_QUERIES + CLOSING_IDENTITY_QUERIES;
/// The question checks two instruments, identifies the request, then reads row locks, metadata locks and
/// the selected sessions twice. Each of these fixtures has exactly one holder and no one waiting in front.
const REQUIRED_BLOCKING_QUERIES: u32 = CONTEXT + 2 + (1 + 2 * 3) * QUERIES_WITH_VALUES;
/// The holder's last statement is optional. Refuse one query before the required evidence can be complete.
const TOO_FEW: u32 = REQUIRED_BLOCKING_QUERIES - 1;
/// Most reads use their whole limit. A poll asks for the waits for rows only if the server lists fewer than it counts, and
/// for whoever has the rows only if somebody waits. A server without a deadlock is not asked for its time zone. A question
/// about a lock looks for the head of a queue only if there is one, and it has nobody else's text to read if the chain has
/// ended. A short list of tables or indexes comes with one statement and not in parts.
fn assert_queries(schedule: &str, manifest: &culprit_core::telemetry::CollectionManifest) {
    let limit = query_limit(schedule);
    assert_eq!(manifest.request.budget.max_queries, limit, "{schedule}");
    let sent = manifest.source_queries;
    let is_expected = match schedule {
        "mysql.activity" => (CONTEXT + 2..=limit).contains(&sent),
        "mysql.deadlock-history" => sent <= limit,
        "mysql.blocking" => sent == REQUIRED_BLOCKING_QUERIES + QUERIES_WITH_VALUES && sent <= limit,
        // Which tables there are, and their rows.
        "mysql.tables" | "mysql.indexes" => sent == CONTEXT + 2 * QUERIES_WITH_VALUES,
        // MySQL answers one statement about all tables. MariaDB is asked which tables there are, then for their columns, and
        // for its warnings, because only they say which table it couldn't open.
        "mysql.sequences" => [QUERIES_WITH_VALUES, 2 * QUERIES_WITH_VALUES + 1].contains(&(sent - CONTEXT)),
        // They leave out what a release doesn't have, and ask in another way if the server refuses the first.
        "mysql.operational" | "mysql.replication" | "mysql.statement-counters" => (CONTEXT + 1..=limit).contains(&sent),
        _ => sent == limit,
    };
    assert!(is_expected, "{schedule}: {sent}");
}
#[tokio::test]
#[ignore = "requires explicit nonce-owned MySQL8.4 or MariaDB11.8 supervisor and private safety receipt directory"]
async fn normal_builtin_mysql_enrollment_automatically_explains_one_native_metadata_owner_without_a_cost_receipt() {
    BlockingFixture::run(|fixture| Box::pin(prove(fixture, Completion::Focused))).await;
}
#[tokio::test]
#[ignore = "requires explicit nonce-owned MySQL8.4 or MariaDB11.8 supervisor and private safety receipt directory"]
async fn normal_builtin_mysql_row_lock_names_the_idle_session_with_its_transaction_and_its_last_statement() {
    BlockingFixture::run(|fixture| Box::pin(prove(fixture, Completion::RowLock))).await;
}
#[tokio::test]
#[ignore = "requires nonce-owned MySQL8.4/MariaDB11.8 supervisor and private safety receipts"]
pub(super) async fn normal_builtin_mysql_incident_resolves_at_the_real_default_cadence_and_retains_the_original_answer()
{
    BlockingFixture::run_default_cadence_recovery(|fixture| {
        Box::pin(prove(fixture, Completion::DefaultCadenceRecovery))
    })
    .await;
}
fn configured(
    source: &culprit_protocol::connection::ConnectionSpec,
    directory: &Path,
) -> (CollectorConfig, Workspace, Enrollment) {
    let (config, workspace) = configured_workspace(source, "CULPRIT_SMOKE_PASSWORD", directory, CONNECTION);
    let plan = Enrollment::resolve(&workspace, &config).unwrap();
    assert_each_read_once(plan.summary.automatic.iter().map(|source| source.recipe_id.as_str()));
    assert!(!plan.summary.gaps.iter().any(|gap| gap.recipe_id.as_deref() == Some("mysql.activity")));
    let schedule = plan.inventory.as_ref().unwrap().targets[0]
        .schedules
        .iter()
        .find(|schedule| schedule.id == "mysql.activity")
        .unwrap();
    assert_eq!(schedule.every_seconds, default_period(&schedule.id));
    assert_eq!(
        schedule.budget.max_queries,
        query_limit(&schedule.id),
        "focused policy cannot enlarge baseline native work"
    );
    let ScheduledCollection::Activity { policy } = &schedule.collection else { panic!() };
    assert_eq!((policy.blocked_after_ms, policy.running_after_ms), (30_000, None));
    assert!(
        plan.profiles.values().all(|profile| profile.qualification().is_none() && profile.builtin_policy().is_some())
    );
    assert_eq!(
        plan.backend(&workspace)
            .investigation_budget(CONNECTION, &CollectionSubject::Database, TelemetryCollection::Activity)
            .unwrap(),
        Some(CollectionBudget::default())
    );
    (config, workspace, plan)
}
async fn step(
    runner: &mut FleetRunner<'_>,
    cancellation: &CancellationToken,
    events: &mut Vec<FleetCollectionEvent>,
    completion: Completion,
) {
    assert!(!cancellation.is_cancelled());
    let result = clock::run_without_waiting(runner, cancellation, 1, |event| {
        events.push(event.clone());
        let schedules: Vec<_> = events.iter().map(|event| event.schedule.as_str()).collect();
        assert!(events.len() <= completion.most_captures(), "more captures than expected: {schedules:?}");
        Ok(())
    })
    .await
    .unwrap();
    let schedules: Vec<_> = events.iter().map(|event| event.schedule.as_str()).collect();
    assert_eq!(
        (result.attempts, result.complete, result.incomplete),
        (1, 1, 0),
        "{schedules:?} ended with {:?}",
        events.last()
    );
}
async fn prove(fixture: &mut BlockingFixture, completion: Completion) {
    clock::stay_behind_the_server();
    // Actual timeout and caller-retirement owners settle before the fixture's application lock is established.
    let cancellation =
        crate::registry::mysql_server_tests::cancellation_receipt(Box::pin(fixture.source_cancellation()).await);
    match completion {
        Completion::RowLock => Box::pin(fixture.prepare_row_lock()).await,
        Completion::Focused | Completion::DefaultCadenceRecovery => Box::pin(fixture.prepare()).await,
    }
    Box::pin(fixture.wait_until_blocked_for(TRIGGER_LIMIT)).await;
    assert!(fixture.native_relation_observed);
    let directory = owned::automatic_directory().unwrap();
    let (config, workspace, plan) = configured(&fixture.specification, &directory);
    let inventory = plan.inventory.as_ref().unwrap();
    let journal = FleetJournal::open(&directory.join("fleet"), inventory, &config.shard).await.unwrap();
    let outbox_path = directory.join("outbox");
    let mut outbox = Outbox::create(crate::capture_fixture_roster(), &outbox_path, OutboxLimits::default()).unwrap();
    let synthesis =
        Box::new(synthesis::NativeSynthesis::install(&mut outbox, &workspace, &fixture.cancellation).await.unwrap());
    let backend = plan.backend(&workspace);
    let started = tokio::time::Instant::now();
    let mut events = Vec::new();
    {
        let mut runner = FleetRunner::new(&backend, inventory, &config.shard, &journal, &mut outbox).unwrap();
        Box::pin(step(&mut runner, &fixture.cancellation, &mut events, completion)).await;
        assert_eq!(events[0].schedule, "mysql.activity");
        while !events.iter().any(|event| event.schedule == "mysql.blocking") {
            Box::pin(step(&mut runner, &fixture.cancellation, &mut events, completion)).await;
        }
    }
    assert_eq!(events.iter().filter(|event| event.schedule == "mysql.activity").count(), completion.trigger_poll());
    let trigger = events.iter().rposition(|event| event.schedule == "mysql.activity").unwrap();
    assert_prompt_question(events[trigger..].iter().map(|event| event.schedule.as_str()));
    let original_capture = events[trigger].capture.as_ref().unwrap();
    let focused_capture = events.last().unwrap().capture.clone().unwrap();
    let baseline = Box::new(
        Box::pin(outbox.diagnostic_input(&original_capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION))
            .await
            .unwrap(),
    );
    let focused = Box::new(
        Box::pin(outbox.diagnostic_input(&focused_capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION))
            .await
            .unwrap(),
    );
    let (first, victim, holder, request) = verify_original(fixture, &baseline, &focused);
    // The holder is idle in both cases, and what it ran last is the only trace of the transaction that holds the lock.
    let last = last_statement(&holder);
    if completion == Completion::RowLock {
        verify_row_lock(&victim, &holder);
        assert!(last.contains("UPDATE") && last.contains("value"), "{last}");
    } else {
        let initial_id = &events[0].capture.as_ref().unwrap().observation_id;
        let initial = Box::pin(outbox.diagnostic_input(initial_id, DIAGNOSTIC_CONTROLLER_VERSION)).await.unwrap();
        let (_, seen) = waiter(fixture, &initial);
        assert_eq!(seen.key, victim.key, "the same ALTER TABLE waited in both polls");
        for sample in [seen, &victim] {
            assert_eq!(sample.waiting_on_lock, Some(true));
            assert_eq!(sample.wait.as_ref().unwrap().elapsed_ms, None, "statement time is not lock time");
        }
        assert!(last.contains("SELECT") && last.contains("id"), "{last}");
    }
    let owner = holder.key.session.clone();
    let manifest = Box::new(outbox.verify(&focused_capture.observation_id).await.unwrap());
    let intent = manifest.investigation.as_ref().unwrap().intent_for_source(&focused.source).unwrap();
    let strict =
        Box::pin(crate::registry::mysql_server_tests::strict_refusal(&fixture.specification, &request, TOO_FEW))
            .await
            .unwrap();
    Box::pin(fixture.release_and_complete()).await;
    // Settle the genuine application owner immediately after its selected proof. Any still-due independent
    // Settings baseline then pays the same scheduler/cooldown without holding an unrelated native lock for it.
    {
        let mut runner = FleetRunner::new(&backend, inventory, &config.shard, &journal, &mut outbox).unwrap();
        while baselines().iter().any(|id| !events.iter().any(|event| event.schedule == *id)) {
            Box::pin(step(&mut runner, &fixture.cancellation, &mut events, completion)).await;
        }
    }
    assert_baselines(events.iter().map(|event| event.schedule.as_str()), completion);
    if completion == Completion::DefaultCadenceRecovery {
        let mut runner = FleetRunner::new(&backend, inventory, &config.shard, &journal, &mut outbox).unwrap();
        let after_release = events.len();
        while events.last().unwrap().schedule != "mysql.activity" {
            Box::pin(step(&mut runner, &fixture.cancellation, &mut events, completion)).await;
        }
        assert!(events[after_release..events.len() - 1].iter().all(|event| event.schedule == "mysql.deadlock-history"));
        assert!(
            started.elapsed()
                >= Duration::from_secs(u64::from(MIN_ACTIVITY_POLL_SECONDS) * completion.trigger_poll() as u64),
            "the first activity poll after release owns recovery"
        );
    }
    clock::some_minutes_later();
    let last_capture = events.last().unwrap().capture.clone().unwrap();
    let mut archive = Box::pin(archive::NativeArchive::create(&directory, &fixture.cancellation)).await.unwrap();
    let mut revisions = Vec::new();
    let mut recovery_original = None;
    for entry in archive::retained(&outbox, &fixture.cancellation).await.unwrap() {
        assert_ne!(entry.request.collection(), TelemetryCollection::DerivedDiagnosis);
        let captured = Box::pin(archive.capture(&outbox, &entry, &fixture.cancellation)).await.unwrap();
        if completion == Completion::DefaultCadenceRecovery && captured.original.capture == last_capture {
            recovery_original = Some(Box::new(captured));
        } else {
            revisions.extend(captured.revisions);
        }
    }
    // Both the duration and repeated-sighting paths must open exactly one incident.
    let episodes: BTreeSet<_> = revisions.iter().map(|row| row.revision.episode.id.as_str()).collect();
    assert_eq!(episodes, BTreeSet::from([intent.episode_id.as_str()]));
    let history = Box::new(history::for_episode(&revisions, &intent.episode_id, &first).unwrap());
    assert_eq!(history.first.first, first);
    assert_eq!(history.latest.first, first);
    assert!(matches!(history.latest.report, Some(DiagnosticReport::Blocking { .. })));
    assert!(history.latest.investigation_event.is_some());
    let active = outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 20).await.unwrap();
    let active =
        active.checkpoints.iter().flat_map(|point| &point.episodes).any(|episode| episode.id == history.first.id);
    match completion {
        Completion::Focused | Completion::RowLock => {
            assert!(active);
            assert!(history.latest.recovery.is_none(), "fixture cleanup is not an observed controller recovery");
        }
        Completion::DefaultCadenceRecovery => {
            assert_eq!(history.latest.lifecycle, DiagnosticLifecycle::Resolved);
            assert!(!active, "resolved working state retires while immutable history remains");
            let proof = history.latest.recovery.as_ref().unwrap();
            let recovered = recovery_original.as_ref().unwrap();
            assert_eq!(proof.capture(), &recovered.original);
            assert_eq!(proof.capture().capture, last_capture);
            assert!(history.latest.matches_recovery_header(proof, &recovered.source, &recovered.original, None));
        }
    }
    let incidents = Box::pin(synthesis.drain(&mut outbox, &mut archive, &fixture.cancellation)).await.unwrap();
    let reference = history.references.last().unwrap();
    let incident = incidents.iter().find(|row| row.revision_reference == *reference).unwrap();
    let idle = IdleHolder { session: &owner, last, known: KnownOfHolder::OnlyTheSession };
    synthesis::verify_incident(incident, &history.latest, reference, &victim, &idle, &focused_capture);
    let pages = Box::pin(archive.told_about(CONNECTION)).await;
    told::names_who_has_the_lock(&pages, incident, &idle, &victim);
    history.has_an_analysis_of_each_news_and_of_nothing_else(&incidents);
    Box::pin(write_receipt(
        &mut outbox,
        ReceiptContext {
            plan: &plan,
            events: &events,
            history: &history,
            incidents: &incidents,
            cancellation: &cancellation,
            strict: &strict,
            completion,
            elapsed: started.elapsed(),
        },
    ))
    .await;
    drop(outbox);
    let mut reopened = Outbox::open(crate::capture_fixture_roster(), &outbox_path).unwrap();
    for event in &events {
        reopened.verify(&event.capture.as_ref().unwrap().observation_id).await.unwrap();
    }
}
fn waiter<'a>(
    fixture: &BlockingFixture,
    baseline: &'a DiagnosticInput,
) -> (&'a DiagnosticEvidenceRef, &'a ActivityObservation) {
    let id = fixture.waiter_id.to_string();
    baseline
        .rows
        .iter()
        .find_map(|row| match &row.row.record {
            TelemetryRecord::Activity(actor) if actor.key.session.id == id => Some((&row.reference, actor.as_ref())),
            _ => None,
        })
        .expect("the waiting session")
}
fn verify_original(
    fixture: &BlockingFixture,
    baseline: &DiagnosticInput,
    focused: &DiagnosticInput,
) -> (DiagnosticEvidenceRef, Box<ActivityObservation>, Box<ActivityObservation>, CollectionRequest) {
    let SourceObservation::Activity {
        snapshot, header: Some(ActivityCaptureHeader::FocusedBlocking { result }), ..
    } = &focused.source.observation
    else {
        panic!()
    };
    assert_eq!(result.binding, FocusedRequestBinding::Matched);
    assert_eq!(result.membership, FocusedRequestMembership::Observed);
    assert_eq!(result.request_end, BlockingRequestState::SameStatement);
    assert!(!snapshot.coverage.complete_scope, "one selected hop cannot be a database census");
    assert_eq!(result.closure.max_depth, MAX_NATIVE_DEPTH);
    let (original, victim) = waiter(fixture, baseline);
    assert_eq!(&result.focus.parent, original);
    assert_eq!(result.focus.original.key, victim.key);
    let rows = focused
        .rows
        .iter()
        .map(|row| {
            let TelemetryRecord::Activity(actor) = &row.row.record else { panic!() };
            ActivityFrameRow { observation: actor, reference: Some(&row.reference) }
        })
        .collect::<Vec<_>>();
    let report = culprit_core::analysis::focused_blocking::explain_in_roster(
        &focused.source,
        &rows,
        true,
        &culprit_portable_roster::builtin_roster(),
    )
    .unwrap();
    assert_eq!(&report.original, original);
    assert!(report.context.has_qualified_local_owner());
    let owner =
        rows.iter().find(|row| row.observation.key.session.id == fixture.holder_id.to_string()).unwrap().observation;
    assert!(owner.idle && owner.key.request.is_none() && owner.statement_identity.is_none());
    assert!(!owner.statement.is_available(), "previous/idle SQL is not acquiring-query proof");
    assert!(report.relationships.iter().any(|edge|edge.waiter==victim.key&&edge.owner_observed&&matches!(&edge.owner,ActivityWaitOwner::Session{id,generation:Some(generation)} if id==&owner.key.session.id&&generation==&owner.key.session.generation)));
    (
        original.clone(),
        Box::new(victim.clone()),
        Box::new(owner.clone()),
        CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::focused_blocking(Box::new(result.focus.clone())),
            budget: crate::registry::registration(culprit_mysql_knowledge::ID)
                .unwrap()
                .telemetry_recipes()
                .iter()
                .find(|recipe| recipe.id == "mysql.blocking")
                .unwrap()
                .budget
                .clone(),
        },
    )
}
/// The poll saw the wait itself. The question about it then found who holds the row.
fn verify_row_lock(victim: &ActivityObservation, holder: &ActivityObservation) {
    assert_eq!(victim.waiting_on_lock, Some(true));
    let wait = victim.wait.as_ref().unwrap();
    let is_old = |age: Option<Counter>| age.is_some_and(|age| Duration::from_millis(age.get()) >= TRIGGER_LIMIT);
    assert_eq!(wait.native_type.as_deref(), Some("LOCK WAIT"));
    assert!(is_old(wait.elapsed_ms), "{:?}", wait.elapsed_ms);
    assert!(holder.key.transaction.is_some() && holder.open_transactions == Some(1));
    assert!(is_old(holder.transaction_age_ms), "{:?}", holder.transaction_age_ms);
}
fn last_statement(holder: &ActivityObservation) -> &str {
    let Some(PreviousRequest::Statement { text: DefinitionPayload::Available { text, .. } }) = &holder.previous else {
        panic!("the last statement of the holder: {:?}", holder.previous)
    };
    text
}
struct ReceiptContext<'a> {
    plan: &'a Enrollment,
    events: &'a [FleetCollectionEvent],
    history: &'a history::NativeHistory,
    incidents: &'a [DerivedIncident],
    cancellation: &'a serde_json::Value,
    strict: &'a ReadWorkMetrics,
    completion: Completion,
    elapsed: Duration,
}
async fn write_receipt(outbox: &mut Outbox, ctx: ReceiptContext<'_>) {
    let mut originals = Vec::new();
    for event in ctx.events {
        let capture = event.capture.as_ref().unwrap();
        let manifest = outbox.verify(&capture.observation_id).await.unwrap();
        assert_eq!(manifest.status, CollectionStatus::Complete);
        assert_queries(&event.schedule, &manifest);
        let metrics = manifest.read_metrics.as_ref().unwrap();
        assert!(metrics.is_valid() && !metrics.has_unconfirmed_work());
        assert_eq!((metrics.active_tasks, metrics.untracked_tasks), (0, 0));
        assert_eq!(metrics.templates.iter().map(|row| row.completed_tasks).sum::<u32>(), manifest.source_queries);
        if event.schedule == "mysql.blocking" {
            let intent = manifest
                .investigation
                .as_ref()
                .unwrap()
                .intent_for_source(manifest.description.as_ref().unwrap())
                .unwrap();
            assert!(matches!(intent.qualification, RecipeExecutionAdmission::BuiltinSafety { .. }));
            assert!(intent.qualification.cost_evidence().is_none());
        }
        originals.push(serde_json::json!({"capture":capture,"source":manifest.description,"source_queries_including_setup":manifest.source_queries,"read_metrics":metrics}));
    }
    // Serialization is synchronous and follows all native collection phases: no large JSON state in a login future.
    receipt(ctx, originals);
}
fn receipt(ctx: ReceiptContext<'_>, originals: Vec<serde_json::Value>) {
    let ReceiptContext { plan, events, history, incidents, cancellation, strict, completion, elapsed } = ctx;
    owned::write_receipt("automatic-source-incident.json",&serde_json::json!({
        "normal_enrollment":plan.summary,"events":events,"originals":originals,
        "original_incident":history.latest,"retained_revision_references":history.references,
        "stored_incidents":incidents,"installed_default_checks_synthesizer":true,
        "stored_output_native_queries":0,"controller_elapsed_ms":elapsed.as_millis().to_string(),
        "default_attention_ms":30_000,"activity_period_seconds":MIN_ACTIVITY_POLL_SECONDS,
        "trigger_limit_ms":WaitLimit::WAIT.lasts_ms,
        "default_cadence_recovery_exercised":history.latest.recovery.is_some(),
        "source_capture_cap":completion.most_captures(),"source_query_cap_including_setup":events.iter().map(|event| query_limit(&event.schedule)).sum::<u32>(),
        "strict_caller_query_limit":TOO_FEW,"strict_caller_metrics":strict,
        "source_cancellation":cancellation,"measured_cpu":null,"measured_cost_qualification":false,
        "one_hop_only":true,"complete_head_chain":false,"ddl_sandwich_exercised":false,"row_lock_trigger_exercised":completion == Completion::RowLock,
    })).unwrap();
}
#[test]
fn native_automatic_body_stores_concrete_phase_futures_on_the_heap() {
    fn size<A, F: std::future::Future>(_: impl FnOnce(A) -> F) -> (usize, usize) {
        (std::mem::size_of::<F>(), std::mem::size_of::<F::Output>())
    }
    let (future, output) =
        size(|fixture: &'static mut BlockingFixture| prove(fixture, Completion::DefaultCadenceRecovery));
    assert!(future <= 64 * 1024, "actual native automatic future is {future} bytes");
    assert!(output <= 8);
}
