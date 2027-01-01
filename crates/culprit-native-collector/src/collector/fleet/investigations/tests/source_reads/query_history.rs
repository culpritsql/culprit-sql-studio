//! Automatic question planning/capture/CAS over controlled originals; no cost/native qualification.

use crate::capture_fixtures::mssql_test_ext::MssqlAnswer;
use culprit_mssql::source_read::query_compilation::{QueryCompilationGap, QueryCompilationSelection};

use super::archive::Archive;
use super::*;
use crate::capture_fixtures::diagnostic_originals::DiagnosticOriginalCase;
use crate::capture_fixtures::diagnostic_originals::diagnostic_original_evidence;
use crate::capture_fixtures::failing_hours::failing_hour;
use crate::capture_fixtures::query_compilation_followup::QueryCompilationFollowupCase;
use crate::capture_fixtures::query_compilation_followup::query_compilation_followup_result;
use crate::collector::fleet::investigations::tests::support::{assert_no_lost_change, capture_frame};
use crate::collector::{
    diagnostics::{DiagnosticPolicies, follow_hour},
    outbox::{Files, Outbox, records::diagnostics::save_hour},
};
use culprit_checks::work_share::incident::{HourIncident, ShownBy};
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::recovery::RecoveryRead as _;
use culprit_model::{ErrorCode, plan::digest};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{DiagnosticAnalysisStatus, DiagnosticLifecycle, OutboxLimits, SourcePartition, TelemetryStream};
use std::sync::atomic::Ordering;
use tokio_util::sync::CancellationToken;

pub(in crate::collector::fleet::investigations) fn frame(
    original: &Frame,
    focus: &SourceReadFocus,
    execution: &SourceReadExecutionScope,
) -> Frame {
    let (source, records) = query_compilation_followup_result(
        &original.source,
        &original.records,
        focus,
        execution,
        QueryCompilationFollowupCase::Exact,
    );
    Frame { source, records }
}
pub(in crate::collector::fleet::investigations) async fn fixture() -> Harness {
    fixture_with_fence(None).await
}
async fn fixture_with_fence(fence: Option<&culprit_evidence::delivery::mutations::Fence>) -> Harness {
    let (source, records) = diagnostic_original_evidence(DiagnosticOriginalCase::HistoryException);
    fixture_with(Frame { source, records }, fence).await
}
pub(super) async fn fixture_with(
    frame: Frame,
    fence: Option<&culprit_evidence::delivery::mutations::Fence>,
) -> Harness {
    let mut fixture = match fence {
        Some(fence) => Harness::with_archived_query_history(frame.clone(), fence).await,
        None => Harness::with_query_history(frame.clone()).await,
    };
    fixture.backend.recipe.id = "fixture.automatic-query-compilation".into();
    fixture.backend.recipe.selector = SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory).selector();
    let execution = SourceReadExecutionScope::from_context(
        SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory),
        &fixture.backend.activity.source.source_read_context().unwrap(),
    )
    .unwrap();
    let RecipeAdmission::Measured(receipt) = &mut fixture.backend.recipe.admission else { panic!() };
    receipt.recipe_id = fixture.backend.recipe.id.clone();
    receipt.selector = fixture.backend.recipe.selector.clone();
    receipt.scope = RecipeCostScope::NativeRead(execution);
    let page = fixture.outbox.status(20, None).await.unwrap();
    let sample = page
        .entries
        .iter()
        .find(|entry| matches!(entry.request.selection, CollectionSelection::QueryHistory { .. }))
        .unwrap()
        .capture
        .observation_id
        .clone();
    follow_failing_hour(&mut fixture.outbox, &fixture.inventory, &sample, &frame).await;
    fixture
}

/// The analysis of the hour finds that its queries failed more often than ever before. That opens an incident.
pub(super) async fn follow_failing_hour(outbox: &mut Outbox, inventory: &FleetInventory, sample: &str, frame: &Frame) {
    let (id, hour) = (sample.to_owned(), failing_hour(&frame.source, &frame.records));
    let save = move |files: &mut Files| files.journal.with_accounted_tx(|tx| save_hour(tx, &id, &hour));
    outbox.files.run(|| save).await.unwrap();
    let policies = DiagnosticPolicies::from_inventory(inventory, "one").unwrap();
    let is_followed = follow_hour(outbox, &std::sync::Arc::new(policies)).await.unwrap();
    if !is_followed {
        // It waits for the diagnosis of its capture. If that rests after an error, only this names the error.
        let (failing, undiagnosed) = (outbox.records().failing(), outbox.returning().undiagnosed());
        let (stale, refused) = (outbox.delivery().stale_input().await, outbox.delivery().newest_refusals());
        let of_the_hour = "SELECT json_group_array(json_array(i.rowid,i.acknowledged,i.evidence_only,i.broken_rule,i.controller_version,
            i.observation_id=?1,(SELECT count(*) FROM diagnostic_hours h WHERE h.observation_id=i.observation_id))) FROM diagnostic_inputs i";
        let id = sample.to_owned();
        let read = move |files: &mut Files| {
            Ok(files.journal.test_conn().query_row(of_the_hour, [id], |row| row.get::<_, String>(0)).unwrap())
        };
        let inputs = outbox.files.run(|| read).await.unwrap();
        panic!("nobody follows the hour: {failing:?}, {undiagnosed:?}, {stale:?}, {refused:?}, inputs {inputs}");
    }
}

/// The only incident, which is about the failures of a statement.
pub(super) async fn failing_statement(outbox: &Outbox) -> DiagnosticEpisode {
    assert_no_lost_change(outbox);
    let page = outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 8).await.unwrap();
    let mut incidents = page.checkpoints.into_iter().flat_map(|checkpoint| checkpoint.episodes).collect::<Vec<_>>();
    let incident = incidents.pop().unwrap();
    assert!(incidents.is_empty(), "{incidents:?}");
    assert_eq!(HourIncident::of(incident.signal.heavy_statement().unwrap()).shown_by, ShownBy::FailedRuns);
    incident
}

#[tokio::test]
async fn failed_query_history_automatically_captures_one_existing_compilation_reader_and_persists_exact_answer() {
    let mut runtime = Runtime::from_captured_fixture(fixture().await).await;
    let original = failing_statement(&runtime.fixture.outbox).await;
    assert!(matches!(
        original.source_reads.get(SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory)).unwrap().state,
        SourceReadStageState::Deferred { .. }
    ));
    assert!(runtime.enroll().await);
    let job = runtime.take_focus().await;
    let result = runtime.execute(&job).await;
    let Outcome::FocusedComplete { result: capture } = result.outcome else {
        panic!("one confirmed native-source-shaped answer")
    };
    runtime.finish(Outcome::FocusedComplete { result: capture.clone() }).await;
    let input = runtime
        .fixture
        .outbox
        .diagnostic_input(&capture.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)
        .await
        .unwrap();
    assert_eq!(input.rows.len(), 1, "the exact canonical body is retained by the existing full verifier");
    let policies = runtime.policies();
    assert_eq!(
        analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await.unwrap(),
        1
    );
    let answered = failing_statement(&runtime.fixture.outbox).await;
    assert_eq!(answered.id, original.id);
    let SourceReadStageState::Answered { answer } =
        &answered.source_reads.get(SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory)).unwrap().state
    else {
        panic!()
    };
    let SourceReadAnswer::Mssql(MssqlAnswer::QueryCompilation(answer)) = answer.as_ref() else { panic!() };
    assert!(matches!(answer.selection, QueryCompilationSelection::Observed { .. }));
    assert_eq!(answer.unresolved, QueryCompilationGap::ALL);
    assert_eq!(answered.first, original.first);
    assert_eq!(answered.report, original.report);
    assert_eq!(answered.analysis, DiagnosticAnalysisStatus::Recorded);
    assert_eq!(answered.lifecycle, DiagnosticLifecycle::Active, "only quiet hours end it");
    runtime.reconcile().await;
    assert!(!runtime.enroll().await);
    assert_eq!(runtime.native_calls(), [1; 5]);
    assert!(runtime.fixture.outbox.investigation_parent_keys().await.unwrap().is_empty());
}

/// The hour that opened the incident is gone when somebody asks about it. Every step of the question is stored all the same,
/// and a collector that starts with nothing but the archive still has what came of it.
#[tokio::test]
async fn the_stored_analysis_of_a_failing_statement_has_each_step_of_its_question_and_the_answer() {
    use DiagnosticInvestigationOutcome::{Admitted, Captured, Refused};
    use SourceReadStageState as State;
    for refusal in [Some(ErrorCode::PermissionDenied), None] {
        let archive = Archive::new().await;
        let mut fixture = fixture_with_fence(Some(&archive.owner)).await;
        fixture.backend.focus_refusal = refusal;
        let mut runtime = Runtime::from_captured_fixture(fixture).await;
        let opened = failing_statement(&runtime.fixture.outbox).await;
        assert!(runtime.enroll().await);
        let job = runtime.take_focus().await;
        let ended = runtime.execute(&job).await.outcome;
        let result = if let Outcome::FocusedComplete { result } = &ended { Some(result.clone()) } else { None };
        runtime.finish(ended).await;
        assert_eq!(archive.analyze(&mut runtime).await, u32::from(refusal.is_none()));

        let stored = runtime.stored_revisions(&opened.id).await;
        assert_eq!(stored[0].episode, opened);
        for (before, after) in stored.iter().zip(&stored[1..]) {
            assert_eq!(after.previous_revision, Some(before.episode.revision), "a step is missing");
            assert!(after.episode.only_changed_questions(&before.episode));
        }
        let steps = stored.iter().filter_map(|revision| revision.investigation.as_deref()).map(|event| &event.outcome);
        let steps = steps.collect::<Vec<_>>();
        let last = &stored.last().unwrap().episode;
        match (
            &last.source_reads.get(SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory)).unwrap().state,
            result,
        ) {
            (State::Refused { issue }, None) => {
                assert!(matches!(&steps[..], [Admitted, Refused { issue: told }] if told == issue), "{steps:?}");
            }
            (State::Answered { answer }, Some(result)) => {
                let is_told = matches!(&steps[..], [Admitted, Captured { capture, .. }] if *capture == result);
                assert!(is_told, "{steps:?}");
                let SourceReadAnswer::Mssql(MssqlAnswer::QueryCompilation(answer)) = answer.as_ref() else { panic!() };
                assert_eq!((&answer.result, &answer.basis), (&result, &opened.first));
                assert!(matches!(answer.selection, QueryCompilationSelection::Observed { .. }));
            }
            (state, result) => panic!("{state:?}, {result:?}"),
        }

        archive.acknowledge(&mut runtime).await;
        let (cold, _directory) = archive.cold_start().await;
        assert_eq!(failing_statement(&cold).await, *last);
    }
}

#[tokio::test]
async fn a_later_read_of_the_same_hour_changes_neither_the_incident_nor_its_answer() {
    let mut runtime = Runtime::from_captured_fixture(fixture().await).await;
    assert!(runtime.enroll().await);
    let job = runtime.take_focus().await;
    let result = runtime.execute(&job).await;
    let Outcome::FocusedComplete { result: capture } = result.outcome else { panic!() };
    runtime.finish(Outcome::FocusedComplete { result: capture.clone() }).await;
    let policies = runtime.policies();
    analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await.unwrap();
    runtime.reconcile().await;
    let answered = failing_statement(&runtime.fixture.outbox).await;
    for case in [DiagnosticOriginalCase::HistoryMultipleFragments, DiagnosticOriginalCase::HistoryZero] {
        let (mut source, records) = diagnostic_original_evidence(case);
        let SourceObservation::QueryHistory(history) = &mut source.observation else { panic!() };
        let owner = history.acquisition_owner.as_mut().unwrap();
        owner.observed_from = "2020-01-01T12:00:05.000000000Z".into();
        owner.observed_until = "2020-01-01T12:00:06.000000000Z".into();
        capture_frame(&mut runtime.fixture.outbox, Frame { source: source.clone(), records }).await;
        analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await.unwrap();
        runtime.investigations.bindings.observe("target", &source, &runtime.fixture.backend.revision).unwrap();
        assert_eq!(failing_statement(&runtime.fixture.outbox).await, answered);
        assert!(!runtime.enroll().await);
    }
    assert_eq!(runtime.native_calls(), [1; 5]);
}

#[tokio::test]
async fn unqualified_cancelled_or_changed_execution_routes_never_open_the_question_reader() {
    for reason in ["cost", "cancel", "process", "role"] {
        let mut fixture = fixture().await;
        match reason {
            "cost" => fixture.backend.recipe.admission = RecipeAdmission::Unqualified,
            "process" | "role" => {
                let SourceObservation::QueryHistory(history) = &mut fixture.backend.activity.source.observation else {
                    panic!()
                };
                let owner = history.acquisition_owner.as_mut().unwrap();
                if reason == "role" {
                    owner.database_writable = Some(false)
                } else {
                    let SourcePartition::InstanceLocal { epoch, .. } = &mut owner.partition else { panic!() };
                    *epoch = Some("replacement-native-process".into());
                }
                fixture
                    .bindings
                    .observe("target", &fixture.backend.activity.source, &fixture.backend.revision)
                    .unwrap();
            }
            _ => (),
        }
        let cancel = CancellationToken::new();
        if reason == "cancel" {
            cancel.cancel()
        }
        assert!(fixture.prepare(&cancel).await.unwrap().is_empty(), "{reason}");
        assert_eq!(fixture.backend.calls.opened.load(Ordering::SeqCst), 0);
    }
}

async fn large_runtime(fence: Option<&culprit_evidence::delivery::mutations::Fence>) -> Runtime {
    let mut fixture = fixture_with_fence(fence).await;
    let mut budget = fixture.backend.recipe.budget.clone();
    // A bounded controlled source response, within the existing ordinary caller envelope. Not native qualification.
    budget.page_rows = 64;
    budget.max_snapshot_rows = 64;
    fixture.backend.recipe.budget = budget.clone();
    let RecipeAdmission::Measured(receipt) = &mut fixture.backend.recipe.admission else { panic!() };
    receipt.tested_budget = budget;
    let mut runtime = Runtime::from_captured_fixture(fixture).await;
    assert!(runtime.enroll().await);
    let intent = runtime
        .fixture
        .journal
        .focused_intents()
        .await
        .unwrap()
        .into_iter()
        .find(|intent| matches!(intent.focus, DiagnosticFocus::SourceRead { .. }))
        .unwrap();
    let DiagnosticFocus::SourceRead { focus } = &intent.focus else { panic!() };
    let execution = intent.native_execution().unwrap();
    let (source, records) = query_compilation_followup_result(
        &runtime.fixture.backend.activity.source,
        &runtime.fixture.backend.activity.records,
        focus,
        execution,
        QueryCompilationFollowupCase::LargeUnrelated,
    );
    runtime.fixture.backend.source_read_result = Some(Frame { source, records });
    runtime
}

#[tokio::test]
async fn large_unrelated_roster_keeps_one_original_position_through_local_restart_and_checks_bytes_after_selection() {
    let mut runtime = large_runtime(None).await;
    let job = runtime.take_focus().await;
    let result = runtime.execute(&job).await;
    let Outcome::FocusedComplete { result: capture } = result.outcome else { panic!() };
    let root = runtime.fixture._directory.path().join("outbox");
    let manifest = Outbox::inspect_manifest(&root, &capture.capture.observation_id).await.unwrap().unwrap();
    let file = manifest.files.iter().find(|file| file.stream == TelemetryStream::OperationalSamples).unwrap();
    assert!(file.bytes > 4 * 1024 * 1024, "the original entire file exceeds the unchanged restored-input allowance");
    let input = runtime
        .fixture
        .outbox
        .diagnostic_input(&capture.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)
        .await
        .unwrap();
    assert_eq!(input.rows.len(), 1);
    assert_eq!(input.rows[0].reference.row_ordinal, 20);
    let expected = input.rows[0].reference.clone();
    runtime = super::recovery::restart(runtime, 0).await;
    let reopened = runtime
        .fixture
        .outbox
        .diagnostic_input(&capture.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)
        .await
        .unwrap();
    assert_eq!(reopened.rows[0].reference, expected);
    // Tamper with unrelated SQL after the selected original. A selected prefix is never published before EOF.
    let path = root.join("captures").join(&capture.capture.observation_id).join(&file.file);
    let mut bytes = std::fs::read(&path).unwrap();
    let at = bytes.windows(b"column_".len()).rposition(|text| text == b"column_").unwrap() + b"column_".len();
    bytes[at] = b'X';
    std::fs::write(&path, bytes).unwrap();
    assert!(
        runtime
            .fixture
            .outbox
            .diagnostic_input(&capture.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)
            .await
            .is_err()
    );
    assert_eq!(runtime.native_calls(), [1; 5]);
}

#[tokio::test]
async fn large_pending_original_cold_restore_keeps_selected_ordinal_and_cancelled_analysis_cannot_open_a_source() {
    use crate::collector::delivery::{
        diagnostic_recovery::{load_diagnostic_checkpoint, load_diagnostic_input},
        object_store::{NativeRecovery, ObjectRecoveryStore, files::FileObjects},
        recovery::RecoveryStore,
    };
    let archive = tempfile::tempdir().unwrap();
    let contract = Contract::new(
        "pipeline".into(),
        "one".into(),
        "file:query-compilation".into(),
        digest(b"query-compilation-contract"),
    )
    .unwrap();
    let store = ObjectRecoveryStore::create(
        NativeRecovery::fixture(),
        FileObjects::at(&archive.path().join("recovery")),
        contract.clone(),
    )
    .await
    .unwrap();
    let owner = store.acquire().await.unwrap();
    let mut runtime = large_runtime(Some(&owner)).await;
    let original = failing_statement(&runtime.fixture.outbox).await;
    let job = runtime.take_focus().await;
    let result = runtime.execute(&job).await;
    let Outcome::FocusedComplete { result: capture } = result.outcome else { panic!() };
    let input = runtime
        .fixture
        .outbox
        .diagnostic_input(&capture.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)
        .await
        .unwrap();
    let expected = input.rows[0].reference.clone();
    assert_eq!(expected.row_ordinal, 20);
    let archived = super::recovery::archive_ready(&mut runtime, &store, &owner, &contract).await;
    let result_range = &archived[&capture.capture.observation_id].manifest().range_id;
    let head = store.diagnostic_heads(None, 10).await.unwrap().heads.remove(0);
    let cold_directory = tempfile::tempdir().unwrap();
    let mut cold = Outbox::create_remote(
        crate::collector::capture::test_capture_admission(),
        &cold_directory.path().join("outbox"),
        OutboxLimits::default(),
        store.id(),
    )
    .unwrap();
    cold.recover().await.unwrap();
    cold.restore_diagnostics(load_diagnostic_checkpoint(&store, &head).await.unwrap()).await.unwrap();
    cold.restore_diagnostic_input("saved-source", load_diagnostic_input(&store, result_range).await.unwrap(), &store)
        .await
        .unwrap();
    let sequence = store.diagnostic_heads(None, 1).await.unwrap().high_sequence;
    cold.begin_diagnostic_epoch(&owner, sequence).await.unwrap();
    let restored = cold.diagnostic_input(&capture.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap();
    assert_eq!(restored.rows.len(), 1);
    assert_eq!(restored.rows[0].reference, expected);
    let stopped = CancellationToken::new();
    stopped.cancel();
    let policies = runtime.policies();
    assert_eq!(analyze_pending(&mut cold, &policies, &stopped, 10, Some(&store)).await.unwrap(), 0);
    assert_eq!(
        cold.diagnostic_input_state(&capture, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap(),
        DiagnosticInputState::Pending
    );
    assert_eq!(analyze_pending(&mut cold, &policies, &CancellationToken::new(), 10, Some(&store)).await.unwrap(), 1);
    let answered = failing_statement(&cold).await;
    assert_eq!(answered.id, original.id);
    assert_eq!(answered.first, original.first);
    assert_eq!(answered.report, original.report);
    let SourceReadStageState::Answered { answer } =
        answered.source_reads.get(SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory)).unwrap().clone().state
    else {
        panic!()
    };
    let SourceReadAnswer::Mssql(MssqlAnswer::QueryCompilation(answer)) = *answer else { panic!() };
    let QueryCompilationSelection::Observed { observation, .. } = answer.selection else { panic!() };
    assert_eq!(*observation, expected);
    assert_eq!(runtime.native_calls(), [1; 5]);
}
