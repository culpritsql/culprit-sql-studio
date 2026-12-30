//! Existing scheduler/Outbox owners run sealed synthetic native facts. These are not native cost approvals.

use crate::capture_fixtures::mssql_test_ext::{MssqlDiagnosticFocus, MssqlDiagnosticSignal};
use culprit_core::telemetry::EngineFocus;
use culprit_core::telemetry::EngineSignal;
use culprit_mssql::request_work::{mssql_request_statement_identity, page_waits::focus};

use super::{
    runtime::Runtime,
    support::{Frame, Harness, capture_frame},
};
use crate::capture_fixtures::page_task_holders::PageTaskHolderCase;
use crate::capture_fixtures::page_task_holders::page_task_holder_fixture;
use crate::collector::diagnostics::analyze_pending;
use crate::collector::fleet::journal::{FocusedSettlement, FocusedStage};
use crate::collector::fleet::scheduler::Outcome;
use crate::collector::outbox::DiagnosticInputState;
use crate::collector::outbox::DiagnosticUpdate;
use crate::collector::outbox::Outbox;
use culprit_core::telemetry::*;
use culprit_model::{ErrorCode, error_detail::CollectionStop, plan::digest};
use culprit_protocol::{
    ActivityCondition, CollectionStatus, DiagnosticCaptureRef, DiagnosticLifecycle, NativeReadContext, batch_id,
    collector_fleet::{ActivityPolicy, DiagnosticAnalysisIssue},
};
use std::sync::atomic::Ordering;
use tokio_util::sync::CancellationToken;
mod recovery;

fn activity(long_running: bool, siblings: bool) -> Frame {
    let fixture = page_task_holder_fixture(PageTaskHolderCase::QualifiedBoth);
    let mut records = fixture.activity_rows;
    for (index, row) in records.iter_mut().enumerate() {
        let TelemetryRecord::Activity(row) = row else { panic!() };
        row.elapsed_ms =
            Some(culprit_model::Counter::new(if long_running && (index == 0 || siblings) { 420_000 } else { 1 }));
        // The coordinator waits for its workers. What one of them waits for shows only in the tasks.
        row.wait = Some(ActivityWait {
            class: None,
            identified_resources: Vec::new(),
            native_type: Some("CXCONSUMER".into()),
            elapsed_ms: None,
            owners: Vec::new(),
            resources: None,
        });
        row.key.session.generation = "2020-01-01T11:58:00.0000000".into();
        row.key.request.as_mut().unwrap().generation = format!("2020-01-01T11:58:{:02}.0000000", index + 1);
        row.statement_identity = Some(
            mssql_request_statement_identity(&format!("{:02X}", index + 1).repeat(64), 0, -1, 5)
                .expect("valid synthetic native statement"),
        );
        assert!(culprit_mssql::request_work::matches_identity(
            &row.key,
            row.scope,
            row.statement_identity.as_ref().unwrap()
        ));
    }
    Frame { source: fixture.activity_source, records }
}

async fn fixture(long_running: bool, siblings: bool) -> Harness {
    let mut fixture = Harness::with_activity(activity(long_running, siblings)).await;
    configure_recipe(&mut fixture);
    fixture
}

fn configure_recipe(fixture: &mut Harness) {
    fixture.backend.recipe.id = "fixture.paired-page-tasks".into();
    fixture.backend.recipe.selector = RecipeSelector::Focused(FocusedRecipeKind::Mssql(
        culprit_mssql_portable::capture::MssqlFocusedRecipeKind::PageWaitTasks,
    ));
    let RecipeAdmission::Measured(cost) = &mut fixture.backend.recipe.admission else { panic!() };
    cost.recipe_id = fixture.backend.recipe.id.clone();
    cost.selector = RecipeSelector::Focused(FocusedRecipeKind::Mssql(
        culprit_mssql_portable::capture::MssqlFocusedRecipeKind::PageWaitTasks,
    ));
    assert!(fixture.backend.recipe.is_valid(), "mock accounting is never production qualification");
}

pub(super) fn population_frame(
    activity: &DiagnosticCaptureRef,
    original: &NativeReadContext,
    current: &Frame,
) -> Frame {
    let fixture = page_task_holder_fixture(PageTaskHolderCase::QualifiedBoth);
    let mut source = fixture.page_source;
    let mut records = fixture.page_rows;
    let native = current.source.observation.activity().unwrap();
    let from = chrono::DateTime::parse_from_rfc3339(&native.observed_until).unwrap() + chrono::Duration::seconds(1);
    let at = |milliseconds| (from + chrono::Duration::milliseconds(milliseconds)).to_rfc3339();
    let SourceObservation::Snapshot {
        snapshot,
        scope:
            Some(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::mssql_test_ext::MssqlFact::PageWaitTargetsScope {
                    database_writable,
                    original_activity,
                },
            )),
        ..
    } = &mut source.observation
    else {
        panic!()
    };
    snapshot.observed_from = at(0);
    snapshot.observed_until = at(500);
    *original_activity = Some(activity.clone());
    *database_writable = original.database_writable;
    source.target = current.source.target.clone();
    source.partition = current.source.partition.clone();
    let TelemetryRecord::Operational(row) = &mut records[0] else { panic!() };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
        crate::capture_fixtures::mssql_test_ext::MssqlFact::PageWait(point),
    )) = &mut row.body
    else {
        panic!()
    };
    let TelemetryRecord::Activity(request) = &current.records[0] else { panic!("current native requester") };
    assert_eq!(point.request.key.session.id, request.key.session.id);
    assert_eq!(point.request.key.request.as_ref().unwrap().id, request.key.request.as_ref().unwrap().id);
    point.request = request.as_ref().clone();
    point.statement_identity = request.statement_identity.clone();
    point.observed_from = at(0);
    point.observed_until = at(500);
    point.before_check.as_mut().unwrap().observed_at = at(100);
    point.after_check.as_mut().unwrap().observed_at = at(400);
    point.task_wait.as_mut().unwrap().observed_at = at(0);
    row.key = point.key().unwrap();
    assert!(focus::page_fits_source(point, &source));
    assert!(source.snapshot_read_context().unwrap().matches_earlier_scope(original));
    Frame { source, records }
}

async fn intent(runtime: &Runtime) -> DiagnosticInvestigationIntent {
    let intents = runtime.fixture.journal.focused_intents().await.unwrap();
    let [intent] = intents.as_slice() else { panic!("one population uses the existing queue") };
    intent.clone()
}

/// Lets the login ask this question too, at the same measured cost.
pub(super) fn also_asks(fixture: &mut Harness, selector: FocusedRecipeKind) {
    let mut recipe = fixture.backend.recipe.clone();
    recipe.id = format!("fixture.also-{}", fixture.backend.additional_recipes.len());
    recipe.selector = RecipeSelector::Focused(selector);
    let RecipeAdmission::Measured(cost) = &mut recipe.admission else { panic!() };
    (cost.recipe_id, cost.selector) = (recipe.id.clone(), recipe.selector.clone());
    assert!(recipe.is_valid(), "mock accounting is never production qualification");
    fixture.backend.additional_recipes.push(recipe);
}

async fn long_running(runtime: &Runtime) -> Vec<DiagnosticEpisode> {
    let page = runtime.fixture.outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 10).await.unwrap();
    let episodes = page.checkpoints.into_iter().flat_map(|checkpoint| checkpoint.episodes);
    let long_running = |episode: &DiagnosticEpisode| {
        matches!(episode.signal, DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. })
    };
    episodes.filter(long_running).collect()
}

const TASKS: FocusedRecipeKind =
    FocusedRecipeKind::Mssql(culprit_mssql_portable::capture::MssqlFocusedRecipeKind::PageWaitTasks);
const HOLDERS: FocusedRecipeKind =
    FocusedRecipeKind::Mssql(culprit_mssql_portable::capture::MssqlFocusedRecipeKind::PageTaskHolders);

/// A page wait is over in moments, so its holder is asked for right after the tasks and not after the next poll.
#[tokio::test]
async fn the_question_about_the_holder_follows_the_answer_about_the_tasks_without_another_poll() {
    let mut fixture = fixture(true, false).await;
    also_asks(&mut fixture, HOLDERS);
    let mut runtime = Runtime::from_fixture(fixture).await;
    assert!(runtime.enroll().await);
    let job = runtime.take_focus().await;
    let result = runtime.execute(&job).await;
    assert_eq!(result.event.status, CollectionStatus::Complete);
    runtime.finish(result.outcome).await;
    let policies = runtime.policies();
    analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await.unwrap();
    runtime.follow_read().await;
    let intents = runtime.fixture.journal.focused_intents().await.unwrap();
    let asked = intents.iter().map(|intent| intent.focus.selector()).collect::<Vec<_>>();
    assert_eq!(asked.len(), 2, "{asked:?}");
    assert!(asked.contains(&RecipeSelector::Focused(TASKS)) && asked.contains(&RecipeSelector::Focused(HOLDERS)));
}

/// The login lacks a right, the server doesn't support it, or the read failed. Either way its one chance is over and the general question comes next.
#[tokio::test]
async fn a_question_about_the_tasks_that_fails_makes_room_for_the_general_one() {
    for (code, lacks_permission) in
        [(ErrorCode::PermissionDenied, true), (ErrorCode::Unsupported, false), (ErrorCode::Timeout, false)]
    {
        let mut fixture = fixture(true, false).await;
        also_asks(&mut fixture, FocusedRecipeKind::CurrentRequestWork);
        fixture.backend.focus_refusal = Some(code);
        let mut runtime = Runtime::from_fixture(fixture).await;
        assert!(runtime.enroll().await);
        let tasks = intent(&runtime).await;
        assert_eq!(tasks.focus.selector(), RecipeSelector::Focused(TASKS));
        let job = runtime.take_focus().await;
        let result = runtime.execute(&job).await;
        let told = result.event.refused_followup.as_ref().and_then(|refused| refused.missing_right.clone());
        let expected = lacks_permission.then(|| culprit_model::t!("view.page_tasks.missing_right"));
        assert_eq!(told, expected, "{code:?}");
        runtime.finish(result.outcome).await;
        runtime.follow_read().await;
        let general = intent(&runtime).await;
        assert_eq!(general.focus.selector(), RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork));
        assert_eq!(general.episode_id, tasks.episode_id);
        let stage = tasks.episode_stage_key().unwrap();
        let receipt = runtime.fixture.journal.focused_receipt(&stage).await.unwrap().unwrap();
        let FocusedSettlement::Cancelled { reason } = &receipt.settlement else { panic!("{:?}", receipt.settlement) };
        assert_eq!(reason.lacks_permission(), lacks_permission, "{reason:?}");
        let [episode] = long_running(&runtime).await.try_into().unwrap();
        assert!(episode.analysis.needs_work(), "{:?}", episode.analysis);
    }
}

/// A remembered refusal costs no read. Each new incident of a poll still says once what is missing. One round has to
/// plan all of them, so the clock stands still while the disk works.
async fn new_incidents_after_a_refusal(code: ErrorCode) -> Vec<DiagnosticAnalysisIssue> {
    let mut fixture = fixture(true, true).await;
    fixture.inventory.targets[0].schedules[0].every_seconds = 30 * 60;
    also_asks(&mut fixture, FocusedRecipeKind::CurrentRequestWork);
    fixture.backend.focus_refusal = Some(code);
    let mut later = fixture.backend.activity.records.clone();
    let mut runtime = Runtime::from_fixture(fixture).await;
    assert!(runtime.enroll().await);
    let job = runtime.take_focus().await;
    let result = runtime.execute(&job).await;
    runtime.finish(result.outcome).await;
    runtime.follow_read().await;
    let mut newer = Vec::new();
    for (index, row) in later.iter_mut().enumerate() {
        let TelemetryRecord::Activity(request) = row else { panic!() };
        request.key.request.as_mut().unwrap().generation = format!("2020-01-01T11:58:{}.0000000", 30 + index);
        newer.push(request.key.clone());
    }
    let before = runtime.native_calls();
    runtime.next_baseline(later).await;
    runtime.follow_read().await;
    assert_eq!(runtime.native_calls(), before.map(|count| count + 1), "only the poll");
    let mut issues = Vec::new();
    for episode in long_running(&runtime).await {
        if !newer.iter().any(|key| episode.signal.activity_key() == Some(key)) {
            continue;
        }
        let transitions = runtime.transitions(&episode.first.capture).await;
        let own = transitions.iter().flatten().filter(|revision| revision.episode.id == episode.id);
        let events = own.filter_map(|revision| revision.investigation.as_ref()).collect::<Vec<_>>();
        let [event] = events.try_into().unwrap();
        assert_eq!(event.intent.focus.selector(), RecipeSelector::Focused(TASKS));
        let DiagnosticInvestigationOutcome::Refused { issue } = &event.outcome else { panic!("{:?}", event.outcome) };
        issues.push(issue.clone());
        assert!(episode.analysis.needs_work());
        let intents = runtime.fixture.journal.focused_intents().await.unwrap();
        let general = intents.iter().find(|intent| intent.episode_id == episode.id).unwrap();
        assert_eq!(general.focus.selector(), RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork));
    }
    issues
}
#[tokio::test(start_paused = true)]
async fn every_new_incident_says_which_right_the_question_about_its_tasks_needs() {
    let refusal = super::support::missing_right();
    let issues = new_incidents_after_a_refusal(ErrorCode::PermissionDenied).await;
    assert!(issues.len() > 1);
    assert_eq!(issues, vec![DiagnosticAnalysisIssue::Refused { refusal }; issues.len()]);
}
#[tokio::test(start_paused = true)]
async fn every_new_incident_says_why_the_server_does_not_support_the_question_about_its_tasks() {
    let refusal = super::support::unapproved_release();
    let issues = new_incidents_after_a_refusal(ErrorCode::Unsupported).await;
    assert!(issues.len() > 1);
    assert_eq!(issues, vec![DiagnosticAnalysisIssue::Refused { refusal }; issues.len()]);
}

#[tokio::test]
async fn incident_uses_its_first_authenticated_frame_and_existing_queue_then_retains_independent_task_history() {
    let mut runtime = Runtime::from_fixture(fixture(true, false).await).await;
    runtime.baseline_again().await;
    let checkpoints =
        runtime.fixture.outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 10).await.unwrap();
    let original = checkpoints
        .checkpoints
        .iter()
        .flat_map(|checkpoint| &checkpoint.episodes)
        .find(|episode| {
            matches!(episode.signal, DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. })
        })
        .unwrap()
        .clone();
    assert_ne!(original.first, original.latest, "runtime captured a later baseline, without replacing the first frame");
    assert!(runtime.enroll().await);
    assert!(!runtime.enroll().await);
    let intent = intent(&runtime).await;
    let DiagnosticFocus::Engine(EngineFocus::Mssql(
        crate::capture_fixtures::mssql_test_ext::MssqlDiagnosticFocus::PageWaitTasks {
            focus, original_context, ..
        },
    )) = &intent.focus
    else {
        panic!()
    };
    assert_eq!(focus.parent, original.first);
    assert_ne!(focus.parent, original.latest);
    let preserved = runtime.fixture.outbox.diagnostic_evidence(&focus.parent).await.unwrap();
    let original_input = runtime
        .fixture
        .outbox
        .diagnostic_input(&focus.parent.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)
        .await
        .unwrap();
    assert_eq!(original_context.as_ref(), original_input.activity_frame().unwrap().context());
    let job = runtime.take_focus().await;
    let result = runtime.execute(&job).await;
    assert_eq!(result.event.status, CollectionStatus::Complete);
    let Outcome::FocusedComplete { result: capture } = &result.outcome else { panic!() };
    let capture = capture.clone();
    let manifest = runtime.fixture.outbox.verify(&capture.capture.observation_id).await.unwrap();
    assert_eq!(manifest.investigation_intent().unwrap(), Some(&intent));
    runtime.finish(result.outcome).await;
    let calls = runtime.native_calls();
    let policies = runtime.policies();
    assert_eq!(
        analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await.unwrap(),
        1
    );
    assert_eq!(runtime.native_calls(), calls, "offline interpretation performs no source work");
    let revisions = runtime.revisions(&capture.capture).await;
    let [trigger] = long_running(&runtime).await.try_into().unwrap();
    assert_eq!(trigger.id, intent.episode_id);
    assert_eq!((trigger.lifecycle, &trigger.recovery), (original.lifecycle, &original.recovery));
    assert!(trigger.analysis.needs_work(), "the general question is still owed");
    assert!(trigger.investigation_event.is_some(), "its history names the answer about the tasks");
    let task = revisions
        .iter()
        .find(|revision| {
            matches!(
                revision.episode.signal,
                DiagnosticSignal::Engine(EngineSignal::Mssql(MssqlDiagnosticSignal::PageTaskWait { .. }))
            )
        })
        .unwrap();
    assert_eq!(task.episode.lifecycle, DiagnosticLifecycle::Uncertain);
    assert!(task.episode.recovery.is_none());
    assert!(intent.permits_result_episode(&task.episode));
    assert_eq!(runtime.fixture.outbox.diagnostic_evidence(&original.first).await.unwrap(), preserved);
    assert_eq!(
        runtime.fixture.outbox.diagnostic_input_state(&capture, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap(),
        DiagnosticInputState::Consumed
    );
    runtime.reconcile().await;
    assert!(runtime.fixture.journal.focused_intents().await.unwrap().is_empty());
    assert!(matches!(
        runtime.fixture.journal.focused_stage(&intent.episode_stage_key().unwrap()).await.unwrap(),
        Some(FocusedStage::Completed)
    ));
    assert!(!runtime.enroll().await, "unresolved analysis is not independent population polling");
    assert_eq!(runtime.native_calls(), calls);
}

#[tokio::test]
async fn a_healthy_frame_or_unqualified_population_never_enrolls_or_opens_an_investigation() {
    for healthy in [true, false] {
        let mut fixture = fixture(!healthy, false).await;
        if !healthy {
            fixture.backend.recipe.admission = RecipeAdmission::Unqualified;
        }
        let mut runtime = Runtime::from_fixture(fixture).await;
        let before = runtime.native_calls();
        assert!(!runtime.enroll().await);
        assert_eq!(runtime.native_calls(), before);
        assert_eq!(runtime.fixture.backend.verified.load(Ordering::SeqCst), 0);
        assert!(runtime.fixture.journal.focused_intents().await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn the_tasks_are_asked_about_even_when_the_general_question_may_not_run() {
    let mut fixture = fixture(true, false).await;
    let mut request = fixture.backend.recipe.clone();
    request.id = "fixture.current-request-work".into();
    request.selector = RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork);
    request.admission = RecipeAdmission::Unqualified;
    fixture.backend.additional_recipes.push(request);
    let mut runtime = Runtime::from_fixture(fixture).await;
    assert!(runtime.enroll().await);
    assert!(matches!(
        intent(&runtime).await.focus,
        DiagnosticFocus::Engine(EngineFocus::Mssql(
            crate::capture_fixtures::mssql_test_ext::MssqlDiagnosticFocus::PageWaitTasks { .. }
        ))
    ));
}

#[tokio::test]
async fn several_incident_requests_from_the_same_first_capture_share_one_population_stage() {
    let mut runtime = Runtime::from_fixture(fixture(true, true).await).await;
    assert!(runtime.enroll().await);
    assert_eq!(runtime.fixture.journal.focused_intents().await.unwrap().len(), 1);
    assert!(!runtime.enroll().await);
    assert_eq!(runtime.native_calls(), [2; 5], "two polls and no question yet");
    assert_eq!(runtime.fixture.backend.verified.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn an_empty_partial_population_keeps_its_header_original_and_unresolved_incident_without_fake_recovery() {
    let mut runtime = Runtime::from_fixture(fixture(true, false).await).await;
    assert!(runtime.enroll().await);
    let intent = intent(&runtime).await;
    let DiagnosticFocus::Engine(EngineFocus::Mssql(
        crate::capture_fixtures::mssql_test_ext::MssqlDiagnosticFocus::PageWaitTasks {
            focus, original_context, ..
        },
    )) = &intent.focus
    else {
        panic!()
    };
    let mut empty = population_frame(&focus.parent.capture_ref(), original_context, &runtime.fixture.backend.activity);
    empty.records.clear();
    let SourceObservation::Snapshot {
        snapshot,
        scope:
            Some(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::mssql_test_ext::MssqlFact::PageWaitTargetsScope { .. },
            )),
        ..
    } = &mut empty.source.observation
    else {
        panic!()
    };
    snapshot.records = 0;
    snapshot.sources[0].records = 0;
    assert_eq!(snapshot.sources[0].state, culprit_model::SourceState::Partial);
    runtime.fixture.backend.page_tasks = Some(empty);
    let job = runtime.take_focus().await;
    let result = runtime.execute(&job).await;
    let Outcome::FocusedComplete { result: capture } = &result.outcome else { panic!() };
    let capture = capture.clone();
    runtime.finish(result.outcome).await;
    let policies = runtime.policies();
    analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await.unwrap();
    let revisions = runtime.revisions(&capture.capture).await;
    assert!(revisions.is_empty(), "no task waited, so there is no new incident");
    let [trigger] = long_running(&runtime).await.try_into().unwrap();
    assert_eq!((&trigger.id, &trigger.first), (&intent.episode_id, &focus.parent));
    assert!(trigger.analysis.needs_work(), "the general question is still owed");
    assert!(trigger.investigation_event.is_some(), "its history names the answer about the tasks");
    assert_eq!(trigger.lifecycle, DiagnosticLifecycle::Active);
    assert!(trigger.recovery.is_none());
    runtime.reconcile().await;
    assert!(!runtime.enroll().await);
}

/// The number is about this incident's own query. It is unknown as soon as the read didn't see every task.
#[tokio::test]
async fn the_history_says_that_no_task_waited_only_after_a_complete_read() {
    use CollectionStop::{RowLimit, SourceUnavailable};
    use culprit_model::StateSourceCoverage;
    for (waits, stopped, expected, said) in [
        (true, None, Some(1), "one of this query's tasks waited for a page"),
        (false, None, Some(0), "none of this query's tasks waited for a page"),
        (true, Some(SourceUnavailable), None, "didn't see all tasks of this query"),
        (false, Some(RowLimit), None, "didn't see all tasks of this query"),
    ] {
        let mut runtime = Runtime::from_fixture(fixture(true, false).await).await;
        assert!(runtime.enroll().await);
        let intent = intent(&runtime).await;
        let DiagnosticFocus::Engine(EngineFocus::Mssql(MssqlDiagnosticFocus::PageWaitTasks {
            focus,
            original_context,
            ..
        })) = &intent.focus
        else {
            panic!()
        };
        let current = &runtime.fixture.backend.activity;
        let mut answer = population_frame(&focus.parent.capture_ref(), original_context, current);
        let SourceObservation::Snapshot { snapshot, .. } = &mut answer.source.observation else { panic!() };
        if !waits {
            answer.records.clear();
        }
        snapshot.records = u32::from(waits);
        let mut coverage = StateSourceCoverage::observed(snapshot.sources[0].source.clone(), snapshot.records, false);
        coverage.stopped = stopped;
        snapshot.sources = vec![coverage];
        let found = |question: &DiagnosticFocus| question.found(&answer.source, &answer.records).unwrap();
        assert_eq!(found(&intent.focus), expected, "{waits} {stopped:?}");
        let mut another = intent.focus.clone();
        let DiagnosticFocus::Engine(EngineFocus::Mssql(MssqlDiagnosticFocus::PageWaitTasks { focus: other, .. })) =
            &mut another
        else {
            panic!()
        };
        other.original.key.session.id = "999".into();
        assert_eq!(found(&another), expected.map(|_| 0), "the task belongs to another query");

        runtime.fixture.backend.page_tasks = Some(answer);
        let job = runtime.take_focus().await;
        let result = runtime.execute(&job).await;
        assert!(matches!(result.outcome, Outcome::FocusedComplete { .. }));
        let recorded = runtime.transitions(&focus.parent.capture).await.into_iter().flatten();
        let mut answers = recorded.filter_map(|revision| match revision.investigation?.outcome {
            DiagnosticInvestigationOutcome::Captured { found, .. } => Some(found),
            _ => None,
        });
        assert_eq!((answers.next(), answers.next()), (Some(expected), None));
        assert!(intent.focus.finding(expected).unwrap().render().contains(said));
    }
}

#[tokio::test]
async fn changed_route_refuses_before_open_and_failed_native_describe_keeps_the_admitted_parent() {
    for changed_route in [true, false] {
        let mut runtime = Runtime::from_fixture(fixture(true, false).await).await;
        assert!(runtime.enroll().await);
        let intent = intent(&runtime).await;
        let job = runtime.take_focus().await;
        let before = runtime.native_calls();
        if changed_route {
            runtime.fixture.backend.changed.store(true, Ordering::SeqCst);
            let result = runtime.execute(&job).await;
            assert_eq!(runtime.native_calls(), before);
            runtime.finish(result.outcome).await;
        } else {
            runtime.fixture.backend.focus_failure = Some(CollectionStop::SourceUnavailable);
            let result = runtime.execute(&job).await;
            assert!(matches!(result.event.status, CollectionStatus::Incomplete(CollectionStop::SourceUnavailable)));
            let capture = result.event.capture.clone().unwrap();
            let owner = DiagnosticInvestigationLineage::from_intent(&intent).unwrap();
            let receipt = runtime.fixture.outbox.attempt_receipt(&capture, Some(&owner)).await.unwrap();
            let bytes = std::fs::read(
                runtime
                    .fixture
                    ._directory
                    .path()
                    .join("outbox/captures")
                    .join(&capture.observation_id)
                    .join("manifest.json"),
            )
            .unwrap();
            assert!(bytes.len() <= crate::collector::collection_files::MAX_MANIFEST_BYTES);
            assert_eq!(receipt.manifest_sha256, Some(digest(&bytes).into()));
            let manifest: CollectionManifest = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(manifest.status, CollectionStatus::Incomplete(CollectionStop::SourceUnavailable));
            assert!(manifest.description.is_none());
            assert_eq!(manifest.investigation_intent().unwrap(), Some(&intent));
            assert!(runtime.fixture.outbox.diagnostic_evidence(intent.focus.parent()).await.is_ok());
            assert_eq!(runtime.native_calls()[4], before[4] + 1, "the same native observer is closed");
            runtime.finish(result.outcome).await;
        }
    }
}

#[tokio::test]
async fn pending_question_reopens_with_its_exact_first_frame_context_and_pin_without_dispatch() {
    let mut runtime = Runtime::from_fixture(fixture(true, false).await).await;
    assert!(runtime.enroll().await);
    let intent = intent(&runtime).await;
    let calls = runtime.native_calls();
    let Harness { _directory, inventory, outbox, journal, bindings, backend } = runtime.fixture;
    let path = _directory.path().join("outbox");
    let journal_path = _directory.path().join("fleet");
    drop(outbox);
    drop(journal);
    let mut outbox = Outbox::open(crate::collector::capture::test_capture_admission(), &path).unwrap();
    outbox.recover().await.unwrap();
    let journal = crate::collector::fleet::FleetJournal::open(&journal_path, &inventory, "one").await.unwrap();
    assert_eq!(journal.focused_intents().await.unwrap(), vec![intent.clone()]);
    assert!(outbox.investigation_parent_keys().await.unwrap().contains(&intent.key().unwrap()));
    let original = outbox
        .diagnostic_input(&intent.focus.parent().capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)
        .await
        .unwrap();
    let DiagnosticFocus::Engine(EngineFocus::Mssql(
        crate::capture_fixtures::mssql_test_ext::MssqlDiagnosticFocus::PageWaitTasks { original_context, .. },
    )) = &intent.focus
    else {
        panic!()
    };
    assert_eq!(original_context.as_ref(), original.activity_frame().unwrap().context());
    let mut restarted = Harness { _directory, inventory, outbox, journal, bindings, backend };
    assert!(
        restarted.prepare(&CancellationToken::new()).await.unwrap().is_empty(),
        "the canonical outstanding stage deduplicates after restart"
    );
    assert_eq!(restarted.backend.calls.opened.load(Ordering::SeqCst), calls[1]);
}

#[tokio::test]
async fn missing_independent_cost_evidence_withholds_the_population_without_opening_a_source() {
    let mut fixture = fixture(true, false).await;
    let RecipeAdmission::Measured(receipt) = &mut fixture.backend.recipe.admission else { panic!() };
    receipt.evidence.capture.observation_id = "unavailable-cost-capture".into();
    receipt.evidence.batch_id = batch_id(&receipt.evidence.capture.observation_id, receipt.evidence.stream).unwrap();
    assert!(fixture.backend.recipe.is_valid());
    let mut runtime = Runtime::from_fixture(fixture).await;
    let before = runtime.native_calls();
    assert!(!runtime.enroll().await);
    assert_eq!(runtime.native_calls(), before);
    assert_eq!(runtime.fixture.backend.verified.load(Ordering::SeqCst), 0);
    assert!(runtime.fixture.journal.focused_intents().await.unwrap().is_empty());
}

#[tokio::test]
async fn cancellation_before_native_admission_keeps_the_pending_question_and_original_pin() {
    let mut runtime = Runtime::from_fixture(fixture(true, false).await).await;
    assert!(runtime.enroll().await);
    let intent = intent(&runtime).await;
    let job = runtime.take_focus().await;
    let cancellation = CancellationToken::new();
    cancellation.cancel();
    let admitted =
        crate::collector::fleet::admission::AdmittedBackend::new(&runtime.fixture.backend, tokio::time::Instant::now());
    let before = runtime.native_calls();
    let result = runtime
        .investigations
        .execute(
            &runtime.fixture.backend,
            &admitted,
            &runtime.fixture.journal,
            &mut crate::collector::fleet::storage::CaptureStorage::local(&mut runtime.fixture.outbox),
            &job,
            &cancellation,
        )
        .await
        .unwrap();
    assert_eq!(result.event.status, CollectionStatus::Incomplete(CollectionStop::Cancelled));
    assert_eq!(runtime.native_calls(), before);
    assert!(result.event.capture.is_none());
    runtime.finish(result.outcome).await;
    assert_eq!(runtime.fixture.journal.focused_intents().await.unwrap(), vec![intent.clone()]);
    assert!(runtime.fixture.outbox.investigation_parent_keys().await.unwrap().contains(&intent.key().unwrap()));
    assert!(runtime.fixture.outbox.diagnostic_evidence(intent.focus.parent()).await.is_ok());
}

#[tokio::test]
async fn an_original_missing_token_cannot_starve_an_eligible_sibling_from_the_same_frame() {
    let mut original = activity(true, true);
    let TelemetryRecord::Activity(invalid) = &mut original.records[0] else { panic!() };
    invalid.statement_identity = None;
    let mut fixture = Harness::with_activity(original).await;
    configure_recipe(&mut fixture);
    let mut runtime = Runtime::from_fixture(fixture).await;
    // A checkpoint is an unordered set of episodes. Persist a valid ordering with the ineligible trigger
    // first, using the real observer and writer; no receipt, native row or authority is altered.
    let native = runtime.fixture.backend.activity.clone();
    capture_frame(&mut runtime.fixture.outbox, native).await;
    let input = runtime.fixture.outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap();
    let rows = input
        .rows
        .iter()
        .map(|row| {
            let TelemetryRecord::Activity(observation) = &row.row.record else { panic!() };
            DiagnosticActivityRow { reference: &row.reference, observation }
        })
        .collect::<Vec<_>>();
    let at = chrono::Utc::now().to_rfc3339();
    let observed = observe_diagnostic_activity(
        &input.source,
        &input.parent,
        &rows,
        input.checkpoint.as_ref(),
        &ActivityPolicy::default(),
        &at,
    )
    .unwrap();
    let invalid = rows.iter().find(|row| row.observation.statement_identity.is_none()).unwrap().observation.key.clone();
    let mut update = DiagnosticUpdate {
        historical_episodes: vec![],
        step_id: digest(&serde_json::to_vec(&("invalid-population-trigger-first", &input.parent)).unwrap()),
        analyzed_at: culprit_model::UtcInstant::try_from(at).unwrap(),
        revisions: observed.revisions,
        checkpoint: observed.checkpoint,
    };
    update.checkpoint.episodes.sort_by_key(|episode| episode.signal.activity_key() != Some(&invalid));
    assert_eq!(update.checkpoint.episodes[0].signal.activity_key(), Some(&invalid));
    runtime.fixture.outbox.commit_diagnostics(input, update).await.unwrap();
    let before = runtime.native_calls();
    assert!(runtime.enroll().await);
    let admitted = intent(&runtime).await;
    assert_ne!(admitted.focus.activity_participant().unwrap().original.key, invalid);
    assert!(admitted.focus.activity_participant().unwrap().original.statement_identity.is_some());
    assert_eq!(runtime.fixture.backend.verified.load(Ordering::SeqCst), 1);
    assert_eq!(runtime.native_calls(), before, "invalid triggers do not open native work");
    assert!(!runtime.enroll().await);
    assert_eq!(runtime.fixture.backend.verified.load(Ordering::SeqCst), 1);
}
