//! Actual sealed original captures drive synthetic admission tests; no fixture qualifies production native cost.

use super::{
    runtime::Runtime,
    source_reads::{
        archive::{Archive, has_left},
        recovery::cold_start_with,
    },
    support::{Frame, Harness, capture_frame},
};
use crate::capture_fixtures::mssql_test_ext::{
    DiagnosticEpisodeMssqlTestExt, MssqlDiagnosticSignal, PageTaskHolderFocus,
};
use crate::capture_fixtures::page_task_holders::PageTaskHolderCase;
use crate::capture_fixtures::page_task_holders::page_task_holder_fixture;
use crate::collector::diagnostics::DiagnosticPolicies;
use crate::collector::diagnostics::drain_pending;
use crate::collector::fleet::scheduler::Outcome;
use culprit_core::telemetry::EngineDiagnosis;
use culprit_core::telemetry::EngineFocus;
use culprit_core::telemetry::EngineSignal;
use culprit_core::telemetry::*;
use culprit_mssql::diagnostic_report::MssqlDiagnosticReport;
use culprit_protocol::{
    CollectionSubject, DiagnosisRefusal, DiagnosticLifecycle,
    collector_fleet::{ActivityPolicy, DiagnosticAnalysisIssue},
};
use tokio_util::sync::CancellationToken;

pub(in crate::collector::fleet::investigations) fn focused_frame(focus: &PageTaskHolderFocus) -> Frame {
    let fixture = page_task_holder_fixture(PageTaskHolderCase::QualifiedBoth);
    let mut source = fixture.source;
    let mut records = fixture.records;
    let SourceObservation::Snapshot {
        scope:
            Some(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::mssql_test_ext::MssqlFact::PageTaskHoldersScope { focus: declared, .. },
            )),
        ..
    } = &mut source.observation
    else {
        panic!()
    };
    **declared = focus.clone();
    let TelemetryRecord::Operational(row) = &mut records[0] else { panic!() };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
        crate::capture_fixtures::mssql_test_ext::MssqlFact::PageTaskHolders(point),
    )) = &mut row.body
    else {
        panic!()
    };
    point.focus_key = focus.key().unwrap();
    row.key = point.key().unwrap();
    assert!(focus.accepts_observation(&source.snapshot_read_context().unwrap(), point));
    Frame { source, records }
}

pub(in crate::collector::fleet::investigations) async fn paired_harness() -> Harness {
    paired_harness_of(None).await
}

/// The same, for a queue that has this archive beside it.
async fn paired_harness_of(archive: Option<&Archive>) -> Harness {
    let fixture = page_task_holder_fixture(PageTaskHolderCase::QualifiedBoth);
    let activity = Frame { source: fixture.activity_source, records: fixture.activity_rows };
    let mut harness = match archive {
        Some(archive) => Harness::with_archived_activity(activity, &archive.owner).await,
        None => Harness::with_activity(activity).await,
    };
    let original = harness
        .outbox
        .status(50, None)
        .await
        .unwrap()
        .entries
        .into_iter()
        .find(|entry| matches!(entry.request.selection, CollectionSelection::Activity { focus: None, .. }))
        .unwrap()
        .capture;
    let original =
        harness.outbox.diagnostic_input(&original.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap();
    let mut page_source = fixture.page_source;
    let SourceObservation::Snapshot {
        scope:
            Some(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::mssql_test_ext::MssqlFact::PageWaitTargetsScope { original_activity, .. },
            )),
        ..
    } = &mut page_source.observation
    else {
        panic!()
    };
    *original_activity = Some(original.parent.clone());
    capture_frame(&mut harness.outbox, Frame { source: page_source, records: fixture.page_rows }).await;
    let policies =
        DiagnosticPolicies::for_activity("saved-source", CollectionSubject::Database, ActivityPolicy::default())
            .unwrap();
    drain_pending(&mut harness.outbox, &policies, &CancellationToken::new(), None).await.unwrap();
    let episode = task_episode(&harness).await;
    let recipe = &mut harness.backend.recipe;
    recipe.id = "fixture.task-holders".into();
    recipe.selector = RecipeSelector::Focused(FocusedRecipeKind::Mssql(
        culprit_mssql_portable::capture::MssqlFocusedRecipeKind::PageTaskHolders,
    ));
    let RecipeAdmission::Measured(receipt) = &mut recipe.admission else { panic!() };
    receipt.recipe_id = recipe.id.clone();
    receipt.selector = recipe.selector.clone();
    receipt.scope = RecipeCostScope::Activity(episode.scope.clone());
    assert!(recipe.is_valid(), "the mock verifier is structural, never native cost qualification");
    let native = &mut harness.backend.activity.source;
    let SourceObservation::Activity { snapshot: frame, .. } = &mut native.observation else { panic!() };
    frame.at = "2020-01-01T12:00:02Z".into();
    frame.observed_from = frame.at.clone();
    frame.observed_until = frame.at.clone();
    // The fresh route observation is independently captured; it never replaces the original actor frame.
    capture_frame(&mut harness.outbox, harness.backend.activity.clone()).await;
    drain_pending(&mut harness.outbox, &policies, &CancellationToken::new(), None).await.unwrap();
    harness.bindings.observe("target", &harness.backend.activity.source, &harness.backend.revision).unwrap();
    harness
}

pub(in crate::collector::fleet::investigations) async fn task_episode(harness: &Harness) -> DiagnosticEpisode {
    harness
        .outbox
        .diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 10)
        .await
        .unwrap()
        .checkpoints
        .into_iter()
        .flat_map(|checkpoint| checkpoint.episodes)
        .find(|episode| {
            matches!(
                episode.signal,
                DiagnosticSignal::Engine(EngineSignal::Mssql(MssqlDiagnosticSignal::PageTaskWait { .. }))
            )
        })
        .unwrap()
}

#[tokio::test]
async fn exact_task_question_uses_existing_one_outstanding_queue_and_its_own_native_result_history() {
    let fixture = paired_harness().await;
    let original = task_episode(&fixture).await;
    let mut runtime = Runtime::from_fixture(fixture).await;
    assert!(runtime.enroll().await);
    assert!(!runtime.enroll().await, "one task point has one outstanding question");
    let job = runtime.take_focus().await;
    let intent = runtime.fixture.journal.focused_intent(&job.key).await.unwrap().unwrap();
    let DiagnosticFocus::Engine(EngineFocus::Mssql(
        crate::capture_fixtures::mssql_test_ext::MssqlDiagnosticFocus::PageTaskHolders { focus },
    )) = &intent.focus
    else {
        panic!()
    };
    assert!(original.matches_page_task_holder_focus(focus));
    let before = runtime.native_calls();
    let result = runtime.execute(&job).await;
    let Outcome::FocusedComplete { result: captured } = &result.outcome else { panic!("one owned native aggregate") };
    let captured = captured.clone();
    runtime.finish(result.outcome).await;
    let policies = runtime.policies();
    drain_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), None).await.unwrap();
    let history = runtime.revisions(&captured.capture).await;
    let revision = history.iter().find(|revision| revision.episode.id == original.id).unwrap();
    assert_eq!(revision.episode.lifecycle, DiagnosticLifecycle::Uncertain);
    assert!(revision.episode.recovery.is_none());
    assert!(matches!(
        revision.episode.report,
        Some(DiagnosticReport::Native(EngineDiagnosis::Mssql(MssqlDiagnosticReport::PageTaskHolders { .. })))
    ));
    assert!(revision.inputs.contains(&focus.page));
    assert!(revision.inputs.contains(&focus.participant.parent));
    assert_eq!(runtime.native_calls(), before.map(|count| count + 1));
    runtime.reconcile().await;
    assert!(runtime.fixture.journal.focused_intents().await.unwrap().is_empty());
    assert!(runtime.fixture.outbox.investigation_parent_keys().await.unwrap().is_empty());
}

/// The wait stays a known fact. Its incident says which right its holder needs, and isn't asked about again.
#[tokio::test]
async fn a_login_that_may_not_see_the_holder_leaves_a_task_whose_incident_names_the_missing_right() {
    let mut harness = paired_harness().await;
    harness.backend.focus_refusal = Some(culprit_model::ErrorCode::PermissionDenied);
    let mut runtime = Runtime::from_fixture(harness).await;
    assert!(runtime.enroll().await);
    let job = runtime.take_focus().await;
    let result = runtime.execute(&job).await;
    let refused = result.event.refused_followup.as_ref().unwrap();
    assert_eq!(refused.missing_right, Some(culprit_model::t!("view.page_holders.missing_right")));
    runtime.finish(result.outcome).await;
    runtime.follow_read().await;
    let episode = task_episode(&runtime.fixture).await;
    let refusal = super::support::missing_right();
    assert_eq!(episode.issue, Some(DiagnosticAnalysisIssue::Refused { refusal }));
    assert!(episode.report.is_none());
    assert!(runtime.fixture.journal.focused_intents().await.unwrap().is_empty());
    let before = runtime.native_calls();
    assert!(!runtime.enroll().await);
    assert_eq!(runtime.native_calls(), before);
}

/// A wait is over in moments, and its question can stand in the queue for longer. The server's answer still reaches the
/// incident, also when the archive has taken over what was found before, and after a restart.
#[tokio::test]
async fn an_answer_that_comes_after_the_wait_is_over_still_reaches_its_incident() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Found {
        Here,
        InTheArchive,
        InTheArchiveAfterARestart,
    }
    for found in [Found::Here, Found::InTheArchive, Found::InTheArchiveAfterARestart] {
        let mut archive = Archive::new().await;
        let harness = paired_harness_of(Some(&archive)).await;
        let asked = task_episode(&harness).await;
        let mut runtime = Runtime::from_fixture(harness).await;
        assert!(runtime.try_enroll(Some(&archive.store)).await.unwrap(), "{found:?}");
        runtime.next_baseline(vec![]).await;
        runtime.fifteen_quiet_minutes().await;
        if found != Found::Here {
            let mut left = 0;
            for observation in archive.take_over(&mut runtime).await.into_keys() {
                left += usize::from(has_left(&runtime, &observation).await);
            }
            assert!(left > 0, "the archive has taken nothing over");
            assert!(!has_left(&runtime, &asked.first.capture.observation_id).await, "the question holds its page");
        }
        if found == Found::InTheArchiveAfterARestart {
            runtime = archive.restart(runtime).await;
        }
        let answer = archive.answer(&mut runtime).await;
        // Nothing more is asked about the wait, so its incident is only in the history now.
        let history = runtime.revisions(&answer).await;
        let answered = history.iter().find(|revision| revision.episode.id == asked.id);
        let answered = answered.unwrap_or_else(|| panic!("{found:?}: the answer has changed nothing")).episode.clone();
        assert!(
            matches!(
                answered.report,
                Some(DiagnosticReport::Native(EngineDiagnosis::Mssql(MssqlDiagnosticReport::PageTaskHolders { .. })))
            ),
            "{found:?}: {:?}",
            answered.report
        );
        assert!(runtime.fixture.outbox.delivery().refused_diagnoses().is_empty(), "{found:?}");
    }
}

/// Every diagnosis of this database is damaged in the archive, and a new process has nothing but the archive. Nobody is
/// left who asked, so the operator hears that the history is missing, not that something is wrong with the answer.
#[tokio::test]
async fn an_answer_without_any_saved_incident_says_that_the_history_is_missing() {
    let archive = Archive::new().await;
    let mut runtime = Runtime::from_fixture(paired_harness_of(Some(&archive)).await).await;
    assert!(runtime.try_enroll(Some(&archive.store)).await.unwrap());
    let job = runtime.take_focus().await;
    let answered = runtime.try_execute_from(&job, Some(&archive.store)).await.unwrap();
    let Outcome::FocusedComplete { result } = answered.outcome else { panic!("no answer") };
    let archived = archive.acknowledge(&mut runtime).await;
    let answer = &archived[&result.capture.observation_id].manifest().range_id;
    let directory = tempfile::tempdir().unwrap();
    let mut cold = cold_start_with(directory.path(), &archive.store, &archive.owner, answer, &[]).await;
    drain_pending(&mut cold, &runtime.policies(), &CancellationToken::new(), Some(&archive.store)).await.unwrap();
    let missing = (("saved-source".to_owned(), DiagnosisRefusal::HistoryMissing), 1);
    assert_eq!(cold.delivery().newest_refusals(), [missing].into());
}
