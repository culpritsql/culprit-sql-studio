//! The poll records who waits for whom. What everybody ran comes with a question of its own, right after it.

use super::{
    runtime::{Runtime, replay},
    support::{Frame, Harness},
};
use crate::capture_fixtures::investigations::investigation_fixture;
use culprit_core::telemetry::*;
use culprit_model::{
    Counter, DatabaseIdentity, EngineId,
    error_detail::CollectionStop,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
};
use culprit_mssql::test_support::long_request::session;
use culprit_protocol::{
    ActivityBlockingStatus, ActivityWaitOwner, DiagnosticLifecycle, SourcePartition, SourceWorkState,
    activity::TransactionWaitOwner, collector_fleet::DiagnosticAnalysisIssue,
};
use std::sync::atomic::Ordering;

pub(super) mod statements;

fn blocker() -> ActivityWaitOwner {
    ActivityWaitOwner::Session { id: "51".into(), generation: Some("2020-01-01T08:00:00".into()) }
}

/// One request has waited five seconds for the lock of session 51.
pub(super) fn waits_behind_the_blocker() -> TelemetryRecord {
    let mut record = investigation_fixture().baseline_record.record;
    let TelemetryRecord::Activity(row) = &mut record else { panic!("the fixture has a poll") };
    row.waiting_on_lock = Some(true);
    row.blocking_status = ActivityBlockingStatus::Known;
    let wait = row.wait.as_mut().unwrap();
    wait.class = None;
    wait.identified_resources.clear();
    wait.native_type = Some("native-lock-wait".into());
    wait.elapsed_ms = Some(Counter::new(5_000));
    wait.owners = vec![blocker()];
    assert!(row.is_valid());
    record
}

async fn runtime() -> Runtime {
    let source = investigation_fixture().baseline_source;
    runtime_of(Frame { source, records: vec![waits_behind_the_blocker()] }).await
}

/// The same wait on a server that still knows what a session ran when its request is over.
pub(super) async fn on_a_server_that_remembers() -> Runtime {
    let source = investigation_fixture().baseline_source;
    let mut waiter = waits_behind_the_blocker();
    let TelemetryRecord::Activity(row) = &mut waiter else { panic!("the fixture has a poll") };
    row.session_context = Some(Box::new(session(&row.key, None, SessionNativeContext::Mssql)));
    assert!(row.is_valid() && row.can_be_named_later());
    runtime_of(Frame { source, records: vec![waiter] }).await
}

async fn runtime_of(poll: Frame) -> Runtime {
    Runtime::from_captured_fixture(with_lock_recipe(poll).await).await
}

async fn with_lock_recipe(poll: Frame) -> Harness {
    let mut fixture = Harness::with_activity(poll).await;
    let recipe = &mut fixture.backend.recipe;
    recipe.id = "fixture.blocking-chain".into();
    recipe.selector = RecipeSelector::Focused(FocusedRecipeKind::Blocking);
    let RecipeAdmission::Measured(receipt) = &mut recipe.admission else { panic!("the fixture was measured") };
    receipt.recipe_id = recipe.id.clone();
    receipt.selector = RecipeSelector::Focused(FocusedRecipeKind::Blocking);
    assert!(recipe.is_valid());
    fixture
}

pub(super) async fn incident(runtime: &Runtime) -> DiagnosticEpisode {
    let page = runtime.fixture.outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 10).await.unwrap();
    let mut episodes = page.checkpoints.into_iter().flat_map(|checkpoint| checkpoint.episodes);
    let episode = episodes.next().expect("the wait is an incident");
    assert!(episodes.next().is_none());
    episode
}

/// Until the server has confirmed that this read is over, its pool is held, and so is the next poll. See `holds.rs`.
#[tokio::test]
async fn a_read_of_the_texts_that_may_still_run_costs_the_incident_only_the_texts() {
    let mut runtime = runtime().await;
    assert!(runtime.enroll().await);
    let job = runtime.take_focus().await;
    runtime.fixture.backend.focus_failure = Some(CollectionStop::CancellationUnconfirmed);
    let result = runtime.execute(&job).await;
    runtime.finish(result.outcome).await;
    assert_eq!(runtime.scheduler.focused_state(&job.key).unwrap().source_work, SourceWorkState::Unconfirmed);
    assert_eq!(runtime.fixture.outbox.status(100, None).await.unwrap().unconfirmed_sources, 1);

    let incident = incident(&runtime).await;
    assert_eq!(incident.lifecycle, DiagnosticLifecycle::Active);
    assert!(incident.report.is_none() && incident.answers.is_empty());
    let Some(DiagnosticAnalysisIssue::SourceUnavailable { stopped, .. }) = &incident.issue else {
        panic!("{:?}", incident.issue)
    };
    assert_eq!(*stopped, Some(CollectionStop::CancellationUnconfirmed));

    let root = runtime.fixture._directory.path();
    let poll = replay(&root.join("outbox"), &incident.first.capture_ref().capture, &root.join("poll")).await;
    let [ExportedRecord { record: TelemetryRecord::Activity(waiter), .. }] = poll.as_slice() else {
        panic!("the poll that opened the incident is still there")
    };
    assert_eq!(waiter.wait.as_ref().unwrap().owners, [blocker()]);
}

/// Every node of a YugabyteDB cluster takes reads and writes, so no poll there names a role. A question about a session
/// doesn't need one.
#[tokio::test]
async fn an_incident_of_a_node_that_has_no_role_gets_its_question_asked() {
    let yugabyte = EngineId::from_static("yugabyte");
    let mut source = investigation_fixture().baseline_source;
    source.target = DatabaseIdentity::server(yugabyte.clone(), "db", "fixture.invalid", 5433, None).into();
    let SourceObservation::Activity { snapshot, .. } = &source.observation else { panic!("the fixture has a poll") };
    assert_eq!(snapshot.database_writable, None);
    source.partition = SourcePartition::InstanceLocal {
        member: Some(SharedResourceIdentity {
            engine: yugabyte,
            kind: SharedResourceKind::Node,
            namespace: NativeIdentity::new("fixture-cluster"),
            native: NativeIdentity::new("fixture-node"),
        }),
        epoch: snapshot.epoch.clone(),
    };
    let mut waiter = waits_behind_the_blocker();
    let TelemetryRecord::Activity(row) = &mut waiter else { panic!("the fixture has a poll") };
    let began = "2020-01-01T11:50:00.000001Z";
    row.key.session.generation = began.into();
    row.key.request.as_mut().unwrap().generation = began.into();
    let mut runtime = runtime_of(Frame { source, records: vec![waiter] }).await;

    assert!(runtime.enroll().await);
    let job = runtime.take_focus().await;
    let before = runtime.fixture.backend.calls.observed.load(Ordering::SeqCst);
    // This server only plays a read that fails, and it fails only once it was asked.
    runtime.fixture.backend.focus_failure = Some(CollectionStop::TimedOut);
    runtime.execute(&job).await;
    assert_eq!(runtime.fixture.backend.calls.observed.load(Ordering::SeqCst), before + 1);
}

fn run(epoch: &Option<String>) -> SourcePartition {
    SourcePartition::InstanceLocal {
        member: Some(SharedResourceIdentity {
            engine: EngineId::from_static("mssql"),
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("fixture-replica-set"),
            native: NativeIdentity::new("fixture-server"),
        }),
        epoch: epoch.clone(),
    }
}

/// A distributed transaction that lost its session is on the disk. The server has it again after a restart, with its locks.
#[tokio::test]
async fn the_next_run_of_a_server_is_asked_who_waits_for_a_transaction_that_outlived_the_first() {
    let mut source = investigation_fixture().baseline_source;
    source.partition = run(&source.observation.activity().unwrap().epoch);
    let mut waiter = waits_behind_the_blocker();
    let TelemetryRecord::Activity(row) = &mut waiter else { panic!("the fixture has a poll") };
    let owner = TransactionWaitOwner::Orphaned;
    row.wait.as_mut().unwrap().owners = vec![ActivityWaitOwner::Transaction { native_id: "-2".into(), owner }];
    let mut runtime = runtime_of(Frame { source, records: vec![waiter.clone()] }).await;
    let opened = incident(&runtime).await;

    let source = &mut runtime.fixture.backend.activity.source;
    let SourceObservation::Activity { snapshot, .. } = &mut source.observation else {
        panic!("the fixture has a poll")
    };
    snapshot.epoch = Some("another-start".into());
    source.partition = run(&snapshot.epoch);
    let scope = source.diagnostic_scope().unwrap();
    let RecipeAdmission::Measured(receipt) = &mut runtime.fixture.backend.recipe.admission else {
        panic!("the fixture was measured")
    };
    receipt.scope = RecipeCostScope::Activity(scope);
    runtime.next_baseline(vec![waiter]).await;
    assert_eq!(incident(&runtime).await.id, opened.id);

    assert!(runtime.enroll().await, "{:?}", runtime.only_issue().await);
    let intents = runtime.fixture.journal.focused_intents().await.unwrap();
    let [question] = intents.as_slice() else { panic!("one question") };
    assert_eq!(question.focus.activity_participant().unwrap().epoch.as_deref(), Some("another-start"));
}
