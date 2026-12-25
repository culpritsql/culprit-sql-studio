//! The poll records who waits for whom. What everybody ran comes with a question of its own, right after it.

use super::{
    runtime::{Runtime, replay},
    support::{Frame, Harness},
};
use crate::capture_fixtures::investigations::investigation_fixture;
use culprit_core::telemetry::*;
use culprit_model::{Counter, error_detail::CollectionStop};
use culprit_protocol::{
    ActivityBlockingStatus, ActivityWaitOwner, DiagnosticLifecycle, SourceWorkState,
    collector_fleet::DiagnosticAnalysisIssue,
};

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
    let mut fixture = Harness::with_activity(Frame { source, records: vec![waits_behind_the_blocker()] }).await;
    let recipe = &mut fixture.backend.recipe;
    recipe.id = "fixture.blocking-chain".into();
    recipe.selector = RecipeSelector::Focused(FocusedRecipeKind::Blocking);
    let RecipeAdmission::Measured(receipt) = &mut recipe.admission else { panic!("the fixture was measured") };
    receipt.recipe_id = recipe.id.clone();
    receipt.selector = RecipeSelector::Focused(FocusedRecipeKind::Blocking);
    assert!(recipe.is_valid());
    Runtime::from_captured_fixture(fixture).await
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
