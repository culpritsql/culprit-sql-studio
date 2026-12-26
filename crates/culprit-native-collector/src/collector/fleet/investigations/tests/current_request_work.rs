//! The actual adaptive owner runs on sealed synthetic native events, never on qualified production cost.

use culprit_model::Counter;
use culprit_mysql_knowledge::request_work::{
    MysqlCurrentRequestWork, MysqlCurrentRequestWorkObservation, MysqlStageObservation,
};

use super::{
    runtime::Runtime,
    support::{Frame, Harness, failed_questions},
};
use crate::capture_fixtures::investigations::investigation_fixture;
use crate::collector::diagnostics::analyze_pending;
use crate::collector::fleet::journal::FocusedStage;
use crate::collector::fleet::scheduler::Outcome;
use crate::collector::outbox::DiagnosticInputState;
use crate::collector::outbox::DiagnosticUpdate;
use crate::collector::outbox::Outbox;
use culprit_core::telemetry::*;
use culprit_model::DatabaseIdentity;
use culprit_model::{
    ActivityKey, ActivityScopeBasis, NativeActivityIdentity,
    coverage::StateSourceCoverage,
    error_detail::OutboxProblem,
    identity::{
        FocusedRequestBinding, FocusedRequestMembership, NativeIdentity, SharedResourceIdentity, SharedResourceKind,
    },
    plan::{DefinitionPayload, PayloadUnavailable, digest},
    time::SourceContinuity,
};
use culprit_protocol::{
    ActivityBlockingStatus, ActivityCondition, CollectionStatus, DiagnosticAnalysisStatus, DiagnosticLifecycle,
    SourcePartition, collector_fleet::DiagnosticAnalysisIssue,
};
use std::sync::atomic::Ordering;
use tokio_util::sync::CancellationToken;

fn activity() -> Frame {
    let original = investigation_fixture();
    let mut source = original.baseline_source;
    let mut record = original.baseline_record.record;
    source.target =
        DatabaseIdentity::server(culprit_model::EngineId::from_static("mysql"), "app", "fixture.invalid", 3306, None)
            .into();
    source.partition = SourcePartition::InstanceLocal {
        member: Some(SharedResourceIdentity {
            engine: culprit_model::EngineId::from_static("mysql"),
            kind: SharedResourceKind::Node,
            namespace: NativeIdentity::new("synthetic-native-system"),
            native: NativeIdentity::new("synthetic-native-member"),
        }),
        epoch: source.observation.activity().unwrap().epoch.clone(),
    };
    let SourceObservation::Activity { snapshot, .. } = &mut source.observation else { panic!() };
    snapshot.database_writable = Some(true);
    let TelemetryRecord::Activity(row) = &mut record else { panic!() };
    row.key = ActivityKey {
        session: NativeActivityIdentity { id: "51".into(), generation: "700".into() },
        request: Some(NativeActivityIdentity { id: "19".into(), generation: "1000".into() }),
        transaction: None,
    };
    row.scope = ActivityScopeBasis::RequestDatabase;
    row.database = Some("app".into());
    row.idle = false;
    row.wait = None;
    row.state = "executing".into();
    row.command = Some("SELECT".into());
    row.waiting_on_lock = None;
    row.blocking_status = ActivityBlockingStatus::Known;
    row.elapsed_ms = Some(Counter::new(420_000));
    row.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
    row.statement_identity =
        row.key.request.as_ref().and_then(|request| {
            culprit_mysql_knowledge::activity::activity_statement_identity(&row.key.session, request)
        });
    assert!(row.is_valid());
    Frame { source, records: vec![record] }
}

pub(super) async fn fixture() -> Harness {
    fixture_for(activity()).await
}

async fn fixture_for(activity: Frame) -> Harness {
    let mut fixture = Harness::with_activity(activity).await;
    fixture.backend.recipe.id = "synthetic.current-request-work".into();
    fixture.backend.recipe.selector = RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork);
    let RecipeAdmission::Measured(receipt) = &mut fixture.backend.recipe.admission else { panic!() };
    receipt.recipe_id = fixture.backend.recipe.id.clone();
    receipt.selector = RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork);
    assert!(fixture.backend.recipe.is_valid());
    fixture
}

pub(super) fn focused_frame(focus: &ActivityRequestFocus) -> Frame {
    let observed_at = (chrono::DateTime::parse_from_rfc3339(&focus.original_observed_at).unwrap()
        + chrono::Duration::seconds(1))
    .to_rfc3339();
    let request = focus.original.key.request.as_ref().unwrap();
    let point = MysqlCurrentRequestWorkObservation {
        observed_at: observed_at.clone(),
        actor: focus.original.key.clone(),
        database: "app".into(),
        scope: focus.original.scope,
        statement_identity: focus.statement_identity.clone().unwrap(),
        statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        work: Box::new(MysqlCurrentRequestWork {
            thread_id: focus.original.key.session.generation.clone(),
            statement_event_id: request.id.clone(),
            timer_start_ps: request.generation.clone(),
            timer_wait_ps: Some(Counter::new(9_007_199_254_740_993)),
            rows_examined: Some(Counter::new(9_007_199_254_740_993)),
            rows_sent: Some(Counter::new(1)),
            created_tmp_tables: Some(Counter::new(3)),
            created_tmp_disk_tables: Some(Counter::new(2)),
            sort_merge_passes: Some(Counter::new(7)),
            stage: MysqlStageObservation::NotObserved,
        }),
    };
    let source = culprit_mysql_knowledge::reads::sources::CURRENT_REQUEST_WORK.name.to_owned();
    Frame {
        source: CollectionDescription {
            target: focus.target.clone(),
            partition: focus.partition.clone(),
            source: source.clone(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::current_request_work(
                CurrentRequestWorkProfile::MysqlStatementEvent,
                StateSnapshotDescription {
                    dataset: SnapshotDataset::CurrentRequestWork,
                    observed_from: observed_at.clone(),
                    observed_until: observed_at,
                    records: 1,
                    sources: vec![StateSourceCoverage::collected(source.clone(), 1)],
                },
                FocusedRequestResult {
                    focus: Some(Box::new(focus.clone())),
                    database_writable: focus.database_writable,
                    binding: FocusedRequestBinding::Matched,
                    membership: FocusedRequestMembership::Observed,
                },
            ),
        },
        records: vec![TelemetryRecord::Operational(culprit_core::Observation::engine_sample(
            source,
            point.key().unwrap(),
            culprit_core::facts::MysqlFact::CurrentRequestWork(Box::new(point)).into(),
        ))],
    }
}

fn missing_frame(focus: &ActivityRequestFocus) -> Frame {
    let mut frame = focused_frame(focus);
    let SourceObservation::Snapshot {
        snapshot,
        header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader { result, .. })),
        ..
    } = &mut frame.source.observation
    else {
        panic!()
    };
    snapshot.records = 0;
    snapshot.sources[0] = StateSourceCoverage::observed(frame.source.source.clone(), 0, false);
    result.binding = FocusedRequestBinding::ParticipantMissing;
    result.membership = FocusedRequestMembership::NotObserved;
    frame.records.clear();
    frame
}

async fn selected_intent(runtime: &Runtime) -> DiagnosticInvestigationIntent {
    let intents = runtime.fixture.journal.focused_intents().await.unwrap();
    let [intent] = intents.as_slice() else { panic!("one exact current-work stage") };
    intent.clone()
}

#[tokio::test]
async fn one_admitted_native_event_is_captured_consumed_and_pinned_on_the_original_long_running_episode() {
    let mut runtime = Runtime::from_fixture(fixture().await).await;
    assert!(runtime.enroll().await);
    let intent = selected_intent(&runtime).await;
    assert_eq!(intent.focus.selector(), RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork));
    let original = runtime.fixture.outbox.diagnostic_evidence(intent.focus.parent()).await.unwrap();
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
    assert_eq!(runtime.native_calls(), calls, "offline interpretation performs no new source work");
    let revisions = runtime.revisions(&capture.capture).await;
    let [revision] = revisions.as_slice() else { panic!() };
    assert_eq!(revision.episode.id, intent.episode_id);
    assert_eq!(revision.episode.analysis, DiagnosticAnalysisStatus::Analyzed);
    assert_eq!(revision.episode.lifecycle, DiagnosticLifecycle::Active);
    assert_eq!(revision.episode.latest, intent.focus.parent().clone());
    let report = revision.episode.report.as_ref().unwrap();
    assert!(matches!(report, DiagnosticReport::CurrentRequestWork { .. }));
    assert_eq!(report.references().count(), 1);
    assert!(revision.inputs.contains(intent.focus.parent()));
    assert!(revision.inputs.contains(report.evidence()));
    assert_eq!(runtime.fixture.outbox.diagnostic_evidence(intent.focus.parent()).await.unwrap(), original);
    assert_eq!(
        runtime.fixture.outbox.diagnostic_input_state(&capture, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap(),
        DiagnosticInputState::Consumed
    );
    runtime.reconcile().await;
    assert!(!runtime.enroll().await);
    assert_eq!(runtime.native_calls(), calls);
}

#[tokio::test]
async fn missing_current_work_retains_debt_history_and_one_completed_stage_across_restart() {
    let mut runtime = Runtime::from_fixture(fixture().await).await;
    let checkpoints =
        runtime.fixture.outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 10).await.unwrap();
    let asked = checkpoints
        .checkpoints
        .into_iter()
        .flat_map(|checkpoint| checkpoint.episodes)
        .find(|episode| {
            matches!(episode.signal, DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. })
        })
        .unwrap();
    assert!(asked.analysis.needs_work());
    assert!(runtime.enroll().await);
    let intent = selected_intent(&runtime).await;
    runtime.fixture.backend.current_work = Some(missing_frame(intent.focus.activity_participant().unwrap()));
    let job = runtime.take_focus().await;
    let result = runtime.execute(&job).await;
    let Outcome::FocusedComplete { result: capture } = &result.outcome else { panic!() };
    let capture = capture.clone();
    runtime.finish(result.outcome).await;
    let policies = runtime.policies();
    analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await.unwrap();
    let revisions = runtime.revisions(&capture.capture).await;
    let next = &revisions[0].episode;
    assert_eq!(next.lifecycle, DiagnosticLifecycle::Active, "only a poll of every session shows that it ended");
    assert_eq!(next.analysis, DiagnosticAnalysisStatus::Partial);
    assert_eq!(next.issue, Some(DiagnosticAnalysisIssue::NativeContextGone));
    assert!(next.recovery.is_none());
    assert_eq!(next.first, asked.first);
    assert!(next.report.is_none() && next.retained_in_checkpoint());
    runtime.reconcile().await;
    assert!(matches!(
        runtime.fixture.journal.focused_stage(&intent.episode_stage_key().unwrap()).await.unwrap(),
        Some(FocusedStage::Completed)
    ));
    let calls = runtime.native_calls();
    assert!(!runtime.enroll().await, "analysis debt cannot turn the same consumed stage into repeated native polling");
    assert_eq!(runtime.native_calls(), calls);
    let expected = runtime
        .fixture
        .outbox
        .diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 10)
        .await
        .unwrap()
        .checkpoints;
    let Harness { _directory, inventory, outbox, journal, bindings, backend } = runtime.fixture;
    let path = _directory.path().join("outbox");
    let journal_path = _directory.path().join("fleet");
    drop(outbox);
    drop(journal);
    let mut outbox = Outbox::open(crate::collector::capture::test_capture_admission(), &path).unwrap();
    outbox.recover().await.unwrap();
    let journal = crate::collector::fleet::FleetJournal::open(&journal_path, &inventory, "one").await.unwrap();
    let mut restarted = Harness { _directory, inventory, outbox, journal, bindings, backend };
    assert_eq!(
        restarted.outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 10).await.unwrap().checkpoints,
        expected
    );
    assert!(restarted.outbox.diagnostic_evidence(&asked.first).await.is_ok());
    assert!(matches!(
        restarted.journal.focused_stage(&intent.episode_stage_key().unwrap()).await.unwrap(),
        Some(FocusedStage::Completed)
    ));
    assert!(
        restarted.prepare(&CancellationToken::new()).await.unwrap().is_empty(),
        "reopened durable stage cannot dispatch the same native question"
    );
    assert_eq!(restarted.backend.calls.opened.load(Ordering::SeqCst), calls[0]);
    assert_eq!(restarted.backend.calls.captured.load(Ordering::SeqCst), calls[4]);
}

/// The request goes on, but its question has an answer and isn't asked a second time. So the incident goes on saying what
/// the answer lacked. "Waiting for its turn" would promise what never comes.
#[tokio::test]
async fn an_answer_without_the_request_stays_the_reason_while_the_polls_still_see_it() {
    use culprit_checks::views::incident_history::{HistoryRevision, explain};
    use culprit_protocol::reports::incident_history_report::IncidentHistoryProvenance::ImportedArtifact;
    let mut runtime = Runtime::from_fixture(fixture().await).await;
    let rows = runtime.fixture.backend.activity.records.clone();
    assert!(runtime.enroll().await);
    let intent = selected_intent(&runtime).await;
    runtime.fixture.backend.current_work = Some(missing_frame(intent.focus.activity_participant().unwrap()));
    runtime.answer().await;
    let said = |reason: &'static str| {
        let reason = culprit_model::i18n::MessageValue::keyword(reason);
        culprit_model::message!("view.incident_history.issue", reason = reason)
    };
    for poll in 1..=3 {
        runtime.next_baseline(rows.clone()).await;
        let calls = runtime.native_calls();
        assert!(!runtime.enroll().await, "poll {poll}");
        assert_eq!(runtime.native_calls(), calls, "poll {poll}");
        let revisions = runtime.revisions_of_last_poll().await;
        let revision = revisions.iter().find(|revision| revision.episode.id == intent.episode_id).unwrap();
        assert_eq!(revision.episode.lifecycle, DiagnosticLifecycle::Active, "poll {poll}");
        assert_eq!(revision.episode.analysis, DiagnosticAnalysisStatus::Partial, "poll {poll}");
        let history = explain(&[HistoryRevision { revision, original: None }], ImportedArtifact, true).unwrap();
        let reasons = history.entries[0].reasons.iter().map(|reason| reason.message()).collect::<Vec<_>>();
        assert!(reasons.contains(&said("gone")) && !reasons.contains(&said("queued")), "poll {poll}: {reasons:?}");
    }
}

#[tokio::test]
async fn unqualified_or_selector_mismatched_cost_never_enrolls_a_current_work_source() {
    for unqualified in [true, false] {
        let mut fixture = fixture().await;
        if unqualified {
            fixture.backend.recipe.admission = RecipeAdmission::Unqualified;
        }
        let mut runtime = Runtime::from_fixture(fixture).await;
        if !unqualified {
            // The polls need a catalog that they can use, so it breaks only after them.
            let recipe = &mut runtime.fixture.backend.recipe;
            let RecipeAdmission::Measured(receipt) = &mut recipe.admission else { panic!() };
            receipt.selector = RecipeSelector::Focused(FocusedRecipeKind::Mssql(
                culprit_mssql_portable::capture::MssqlFocusedRecipeKind::RequestMemory,
            ));
            assert!(!recipe.is_valid());
        }
        assert!(!runtime.enroll().await);
        assert_eq!(runtime.native_calls(), [2; 5], "two polls and no question");
        if unqualified {
            assert_eq!(runtime.fixture.backend.components.load(Ordering::SeqCst), 0);
            assert_eq!(runtime.fixture.backend.verified.load(Ordering::SeqCst), 0);
        } else {
            let lost = runtime.fixture.outbox.delivery().newest_refusals();
            assert!(!lost.is_empty() && lost.keys().all(|(_, lost)| lost.rule() == Some("investigation.catalog")));
            assert!(failed_questions(&runtime.fixture.outbox) > 0, "it is tried again");
        }
    }
}

#[tokio::test]
async fn a_caller_cannot_commit_partial_current_work_as_a_completed_native_explanation() {
    let mut runtime = Runtime::from_fixture(fixture().await).await;
    assert!(runtime.enroll().await);
    let intent = selected_intent(&runtime).await;
    let mut frame = focused_frame(intent.focus.activity_participant().unwrap());
    let SourceObservation::Snapshot { snapshot, .. } = &mut frame.source.observation else { panic!() };
    snapshot.sources[0] = StateSourceCoverage::observed(frame.source.source.clone(), 1, false);
    runtime.fixture.backend.current_work = Some(frame);
    let job = runtime.take_focus().await;
    let result = runtime.execute(&job).await;
    let Outcome::FocusedComplete { result: capture } = &result.outcome else { panic!() };
    let capture = capture.clone();
    runtime.finish(result.outcome).await;
    let input = runtime
        .fixture
        .outbox
        .diagnostic_input(&capture.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)
        .await
        .unwrap();
    let rows = input.original_rows();
    let at = "2020-01-01T13:00:00Z";
    let mut analysis = analyze_diagnostic_current_request_work(
        &input.source,
        &input.parent,
        &rows,
        input.checkpoint.as_ref().unwrap(),
        at,
        Some(&intent),
    )
    .unwrap();
    assert_eq!(analysis.revisions[0].episode.analysis, DiagnosticAnalysisStatus::Partial);
    analysis.revisions[0].episode.analysis = DiagnosticAnalysisStatus::Analyzed;
    analysis.revisions[0].id = analysis.revisions[0].expected_id().unwrap();
    analysis.checkpoint.episodes = vec![analysis.revisions[0].episode.clone()];
    let update = DiagnosticUpdate {
        historical_episodes: vec![],
        step_id: digest(b"forged complete current-work analysis"),
        analyzed_at: culprit_model::UtcInstant::parse(at).unwrap(),
        revisions: analysis.revisions,
        checkpoint: analysis.checkpoint,
    };
    let error = runtime.fixture.outbox.commit_diagnostics(input, update).await.unwrap_err();
    assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::Integrity)));
    assert_eq!(
        runtime.fixture.outbox.diagnostic_input_state(&capture, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap(),
        DiagnosticInputState::Pending
    );
    let policies = runtime.policies();
    assert_eq!(
        analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await.unwrap(),
        1
    );
    let revisions = runtime.revisions(&capture.capture).await;
    assert_eq!(revisions[0].episode.analysis, DiagnosticAnalysisStatus::Partial);
    assert!(matches!(revisions[0].episode.report, Some(DiagnosticReport::CurrentRequestWork { .. })));
}

mod mssql;

mod readable_secondary_recovery;
