//! Actual durable Ready/control boundaries survive a lost process without opening a replacement source.

use super::archive::{Archive, open_incidents};
use super::*;
use crate::collector::delivery::diagnostic_recovery::load_diagnostic_checkpoint;
use crate::collector::delivery::diagnostic_recovery::load_diagnostic_input;
use crate::collector::delivery::object_store::{NativeRecovery, ObjectRecoveryStore, files::FileObjects};
use crate::collector::delivery::recovery::RecoveryStore;
use crate::collector::delivery::recovery::stage_and_commit;
use crate::collector::diagnostics::drain_pending;
use crate::collector::fleet::FleetJournal;
use crate::collector::fleet::admission_state::FocusStatus;
use crate::collector::fleet::investigations::Investigations;
use crate::collector::fleet::schedule::Scheduler;
use crate::collector::outbox::Outbox;
use culprit_core::evidence::CommittedRange;
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::recovery::RecoveryRead as _;
use culprit_evidence::delivery::{heads::DiagnosticHead, mutations::Fence};
use culprit_model::plan::digest;
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{
    DiagnosisRefusal, OutboxCaptureState, OutboxLimits, SourceWorkState, collector_fleet::DiagnosticAnalysisIssue,
};
use std::path::Path;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

mod qualification_pins;

/// Stop after the result manifest is durable and native work is quiet, before the Ready transaction.
async fn sealed_source_read(runtime: &mut Runtime) -> (String, String, String) {
    gateway_answer(runtime).await;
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
    let request = CollectionRequest {
        subject: intent.subject(),
        selection: intent.selection().unwrap(),
        budget: intent.qualification.budget().clone(),
    };
    let CollectionSelection::SourceRead { focus, execution } = &request.selection else { panic!() };
    let basis = focus.basis.capture.observation_id.clone();
    let prerequisite = focus.prerequisite.observation().unwrap().capture.observation_id.clone();
    let result = frame(focus, execution.local().unwrap());
    let mut lease = runtime
        .fixture
        .outbox
        .reserve_saved(
            "saved-source",
            &request,
            crate::collector::analytical::test_support::fixture_capture_route("saved-source"),
        )
        .await
        .unwrap();
    let binding = lease.binding_seal().expect("both originals and their result share the saved route");
    let mut writer = crate::collector::record_verification::create_bound(
        crate::collector::capture::test_capture_admission(),
        lease.directory(),
        request,
        lease.identity().clone(),
        Some(DiagnosticInvestigationLineage::from_intent(&intent).unwrap()),
        Some(binding),
    )
    .unwrap();
    lease.source_started().await.unwrap();
    writer.describe(result.source).unwrap();
    writer.write_stream(0, &result.records).unwrap();
    writer.confirm_source(SourceCompletion::Verified).unwrap();
    lease.source_closed(culprit_protocol::SourceShutdown::Quiescent).await.unwrap();
    let manifest = writer.finish(0).unwrap();
    assert_eq!(manifest.status, CollectionStatus::Complete);
    (manifest.capture.observation_id, basis, prerequisite)
}

#[tokio::test]
async fn recovery_rechecks_both_originals_before_making_a_sealed_result_ready() {
    for damage in ["none", "missing basis", "foreign prerequisite"] {
        let mut runtime = Runtime::from_fixture(fixture().await).await;
        let (result, basis, prerequisite) = sealed_source_read(&mut runtime).await;
        let root = runtime.fixture._directory.path().join("outbox");
        drop(runtime.fixture.outbox);
        let manifest = |id: &str| root.join("captures").join(id).join("manifest.json");
        match damage {
            "missing basis" => std::fs::remove_file(manifest(&basis)).unwrap(),
            "foreign prerequisite" => {
                std::fs::copy(manifest(&basis), manifest(&prerequisite)).unwrap();
            }
            _ => {}
        }
        let mut outbox = Outbox::open(crate::collector::capture::test_capture_admission(), &root).unwrap();
        let recovered = outbox.recover().await.unwrap();
        let status = outbox.status(100, None).await.unwrap();
        let entry = status.entries.iter().find(|row| row.capture.observation_id == result).unwrap();
        if damage == "none" {
            assert_eq!((recovered.committed, recovered.quarantined), (1, 0), "{recovered:?}");
            assert_eq!(entry.state, OutboxCaptureState::Ready);
            let input = outbox.diagnostic_input(&result, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap();
            assert_eq!(
                outbox.diagnostic_input_state(&input.parent, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap(),
                DiagnosticInputState::Pending
            );
        } else {
            assert_eq!((recovered.committed, recovered.quarantined), (0, 2), "{damage}: {recovered:?}");
            assert_eq!(entry.state, OutboxCaptureState::Quarantined, "{damage}");
            assert_eq!(
                entry.quarantine_rule.as_ref().unwrap().to_string(),
                "outbox.investigation.prerequisite_quarantined"
            );
            assert_eq!(recovered.quarantine_rules, status.quarantine_rules);
            let damaged = if damage == "missing basis" { &basis } else { &prerequisite };
            assert_eq!(recovered.quarantine_details[0].observation_id, *damaged);
            assert_eq!(recovered.quarantine_details[1].observation_id, result);
            assert!(outbox.diagnostic_input(&result, DIAGNOSTIC_CONTROLLER_VERSION).await.is_err());
            assert!(!outbox.investigation_parent_keys().await.unwrap().is_empty());
        }
        assert_eq!(status.unfinished, 0);
        drop(outbox);
        let mut reopened = Outbox::open(crate::collector::capture::test_capture_admission(), &root).unwrap();
        let second = reopened.recover().await.unwrap();
        assert_eq!((second.committed, second.interrupted, second.quarantined), (0, 0, 0));
        assert_eq!(reopened.status(100, None).await.unwrap().quarantine_rules, status.quarantine_rules);
    }
}

#[tokio::test]
async fn unavailable_parent_admission_keeps_the_sealed_capture_retryable() {
    use culprit_model::{Engine, EngineId, error_detail::OutboxProblem};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    struct AdmitChildOnly(AtomicBool);
    impl culprit_protocol::CaptureFileAdmission<CollectionDescription, TelemetryRecord> for AdmitChildOnly {
        fn require(&self, id: &EngineId) -> culprit_model::Result<Engine> {
            if self.0.swap(true, Ordering::SeqCst) {
                return Err(OutboxProblem::Storage.error());
            }
            culprit_portable_roster::builtin_roster().require(id)
        }
    }

    let mut runtime = Runtime::from_fixture(fixture().await).await;
    let (result, _, _) = sealed_source_read(&mut runtime).await;
    let root = runtime.fixture._directory.path().join("outbox");
    drop(runtime.fixture.outbox);
    let mut blocked = Outbox::open(Arc::new(AdmitChildOnly(AtomicBool::new(false))), &root).unwrap();
    let error = blocked.recover().await.unwrap_err();
    assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::Storage)));
    let status = blocked.status(100, None).await.unwrap();
    assert_eq!(status.unfinished, 1);
    assert!(status.entries.iter().all(|row| row.state != OutboxCaptureState::Quarantined));
    assert!(blocked.diagnostic_input(&result, DIAGNOSTIC_CONTROLLER_VERSION).await.is_err());
    assert!(!blocked.investigation_parent_keys().await.unwrap().is_empty());
    drop(blocked);

    let mut retry = Outbox::open(crate::collector::capture::test_capture_admission(), &root).unwrap();
    assert_eq!(retry.recover().await.unwrap().committed, 1);
    assert!(retry.diagnostic_input(&result, DIAGNOSTIC_CONTROLLER_VERSION).await.is_ok());
}

#[tokio::test]
async fn sealed_result_can_use_the_authenticated_restored_basis_without_local_files() {
    let archive = tempfile::tempdir().unwrap();
    let contract =
        Contract::new("pipeline".into(), "one".into(), "file:source-read".into(), digest(b"source-read-schema"))
            .unwrap();
    let store = ObjectRecoveryStore::create(
        NativeRecovery::fixture(),
        FileObjects::at(&archive.path().join("recovery")),
        contract.clone(),
    )
    .await
    .unwrap();
    let owner = store.acquire().await.unwrap();
    let mut runtime = Runtime::from_fixture(fixture_with_fence(Some(&owner)).await).await;
    let (result, basis, _) = sealed_source_read(&mut runtime).await;
    let archived = archive_ready(&mut runtime, &store, &owner, &contract).await;
    let restored = load_diagnostic_input(&store, &archived[&basis].manifest().range_id).await.unwrap();
    let root = runtime.fixture._directory.path().join("outbox");
    drop(runtime.fixture.outbox);
    std::fs::remove_file(root.join("captures").join(&basis).join("manifest.json")).unwrap();

    let mut reopened = Outbox::open(crate::collector::capture::test_capture_admission(), &root).unwrap();
    reopened.cache_diagnostic_evidence("saved-source", restored).await.unwrap();
    let recovered = reopened.recover().await.unwrap();
    assert_eq!((recovered.committed, recovered.quarantined), (1, 0), "{recovered:?}");
    assert!(reopened.diagnostic_input(&result, DIAGNOSTIC_CONTROLLER_VERSION).await.is_ok());
}

pub(in crate::collector::fleet::investigations::tests) async fn restart(
    runtime: Runtime,
    expected_source_debts: u32,
) -> Runtime {
    restart_during(runtime, 0, expected_source_debts).await
}

/// The process ended during so many reads.
pub(in crate::collector::fleet::investigations::tests) async fn restart_during(
    runtime: Runtime,
    reads: u32,
    expected_source_debts: u32,
) -> Runtime {
    let crowded = runtime.crowded;
    let Harness { _directory, inventory, outbox, journal, bindings, backend } = runtime.fixture;
    drop(outbox);
    drop(journal);
    let mut outbox =
        Outbox::open(crate::collector::capture::test_capture_admission(), &_directory.path().join("outbox")).unwrap();
    let recovered = outbox.recover().await.unwrap();
    assert_eq!(
        (recovered.interrupted, recovered.quarantined, recovered.source_debts),
        (reads, 0, expected_source_debts)
    );
    let journal = FleetJournal::open(&_directory.path().join("fleet"), &inventory, "one").await.unwrap();
    let started = Instant::now();
    let mut scheduler = Scheduler::new(&inventory, "one").unwrap();
    scheduler.restore(journal.scheduler().await.unwrap().unwrap(), started.elapsed(), chrono::Utc::now()).unwrap();
    if let Some(update) = scheduler.resumed_admission_checkpoint(started.elapsed(), chrono::Utc::now()).unwrap() {
        scheduler.persisted(journal.update_scheduler(update).await.unwrap()).unwrap();
    }
    let investigations = Investigations::new(&inventory, "one");
    Runtime {
        fixture: Harness { _directory, inventory, outbox, journal, bindings, backend },
        investigations,
        scheduler,
        started,
        crowded,
    }
}

#[tokio::test]
async fn ready_before_completion_survives_restart_and_settles_only_after_exact_offline_consumption() {
    for quiet in [false, true] {
        let mut runtime = Runtime::from_fixture(fixture().await).await;
        let original = gateway_answer(&mut runtime).await;
        if quiet {
            runtime.fifteen_quiet_minutes().await;
        }
        assert!(runtime.enroll().await);
        let job = runtime.take_focus().await;
        let result = runtime.execute(&job).await;
        let Outcome::FocusedComplete { result: capture } = result.outcome else { panic!() };
        let before = runtime.native_calls();
        // The actual native owner has closed and Ready enrolled the control, but the Fleet completion
        // acknowledgement has not been written. A restored scheduler must initially retain uncertainty.
        let mut runtime = restart(runtime, 0).await;
        let state = runtime.scheduler.focused_state(&job.key).unwrap();
        assert_eq!(state.status, FocusStatus::Pending);
        assert_eq!(state.source_work, SourceWorkState::Unconfirmed);
        assert_eq!(
            runtime.fixture.outbox.diagnostic_input_state(&capture, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap(),
            DiagnosticInputState::Pending
        );
        runtime.reconcile().await;
        assert_eq!(runtime.scheduler.focused_state(&job.key).unwrap().source_work, SourceWorkState::Unconfirmed);
        let policies = runtime.policies();
        assert_eq!(
            analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await.unwrap(),
            1
        );
        let revisions = runtime.revisions(&capture.capture).await;
        let [revision] = revisions.as_slice() else { panic!() };
        assert_eq!(revision.episode.report, original.report);
        assert_eq!(revision.episode.analysis, original.analysis);
        assert_eq!(
            revision.episode.source_read_capture(SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory)),
            Some(&capture)
        );
        runtime.reconcile().await;
        assert!(matches!(runtime.scheduler.focused_state(&job.key).unwrap().status, FocusStatus::Completed { .. }));
        runtime.reconcile().await;
        assert!(runtime.scheduler.focused_state(&job.key).is_none());
        assert!(runtime.fixture.outbox.investigation_parent_keys().await.unwrap().is_empty());
        assert_eq!(
            analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await.unwrap(),
            0
        );
        assert_eq!(runtime.native_calls(), before);
    }
}

#[tokio::test]
async fn enrollment_before_dispatch_survives_restart_without_current_route_authority_or_native_work() {
    let mut runtime = Runtime::from_fixture(fixture().await).await;
    let original = gateway_answer(&mut runtime).await;
    assert!(runtime.enroll().await);
    let before = runtime.native_calls();
    let intents = runtime.fixture.journal.focused_intents().await.unwrap();
    let [intent] = intents.as_slice() else { panic!() };
    let intent = intent.clone();
    let mut runtime = restart(runtime, 0).await;
    runtime.reconcile().await;
    assert!(!runtime.enroll().await, "a saved route is not a current source execution owner");
    assert_eq!(runtime.fixture.journal.focused_intent(&intent.key().unwrap()).await.unwrap(), Some(intent.clone()));
    assert_eq!(episode(&mut runtime).await.report, original.report);
    assert!(runtime.fixture.outbox.investigation_parent_keys().await.unwrap().contains(&intent.key().unwrap()));
    assert_eq!(runtime.native_calls(), before);
}

#[tokio::test]
async fn cold_pending_control_replays_exact_original_and_gateway_proofs_with_no_source_credentials() {
    let archive = tempfile::tempdir().unwrap();
    let contract =
        Contract::new("pipeline".into(), "one".into(), "file:source-read".into(), digest(b"source-read-schema"))
            .unwrap();
    let store = ObjectRecoveryStore::create(
        NativeRecovery::fixture(),
        FileObjects::at(&archive.path().join("recovery")),
        contract.clone(),
    )
    .await
    .unwrap();
    let owner = store.acquire().await.unwrap();
    let mut runtime = Runtime::from_fixture(fixture_with_fence(Some(&owner)).await).await;
    let original = gateway_answer(&mut runtime).await;
    assert!(runtime.enroll().await);
    let job = runtime.take_focus().await;
    let result = runtime.execute(&job).await;
    let Outcome::FocusedComplete { result: capture } = result.outcome else { panic!() };
    let before = runtime.native_calls();
    let archived = archive_ready(&mut runtime, &store, &owner, &contract).await;
    let result_range = &archived[&capture.capture.observation_id].manifest().range_id;
    let directory = tempfile::tempdir().unwrap();
    let mut cold = cold_start(directory.path(), &store, &owner, result_range).await;
    let policies = runtime.policies();
    assert_eq!(analyze_pending(&mut cold, &policies, &CancellationToken::new(), 10, Some(&store)).await.unwrap(), 1);
    let input = cold.diagnostic_input(&capture.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap();
    assert_eq!(input.rows.len(), 1, "the answer quotes the compilation that was read");
    let answer = input.checkpoint.as_ref().unwrap().episodes.iter().find(|episode| episode.id == original.id).unwrap();
    assert_eq!(answer.first, original.first);
    assert_eq!(answer.report, original.report);
    assert_eq!(answer.analysis, original.analysis);
    assert_eq!(
        answer.source_read_capture(SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory)),
        Some(&capture)
    );
    assert_eq!(runtime.native_calls(), before);
}

/// A new queue after the old one was lost. As at every start, the last diagnosis comes back before the waiting answer.
pub(in crate::collector::fleet::investigations::tests) async fn cold_start(
    directory: &Path,
    store: &ObjectRecoveryStore,
    owner: &Fence,
    answer: &str,
) -> Outbox {
    let heads = store.diagnostic_heads(None, 10).await.unwrap().heads;
    assert!(!heads.is_empty());
    cold_start_with(directory, store, owner, answer, &heads).await
}

/// The same with only these diagnoses. The others are damaged in the archive.
pub(in crate::collector::fleet::investigations::tests) async fn cold_start_with(
    directory: &Path,
    store: &ObjectRecoveryStore,
    owner: &Fence,
    answer: &str,
    heads: &[DiagnosticHead],
) -> Outbox {
    let mut cold = Outbox::create_remote(
        crate::collector::capture::test_capture_admission(),
        &directory.join("outbox"),
        OutboxLimits::default(),
        store.id(),
    )
    .unwrap();
    cold.recover().await.unwrap();
    for head in heads {
        cold.restore_diagnostics(load_diagnostic_checkpoint(store, head).await.unwrap()).await.unwrap();
    }
    let answer = load_diagnostic_input(store, answer).await.unwrap();
    cold.restore_diagnostic_input("saved-source", answer, store).await.unwrap();
    let high_sequence = store.diagnostic_heads(None, 1).await.unwrap().high_sequence;
    cold.begin_diagnostic_epoch(owner, high_sequence).await.unwrap();
    cold
}

#[tokio::test]
async fn an_answer_whose_admission_was_lost_with_the_queue_ends_the_question() {
    let archive = tempfile::tempdir().unwrap();
    let contract =
        Contract::new("pipeline".into(), "one".into(), "file:source-read".into(), digest(b"source-read-schema"))
            .unwrap();
    let store = ObjectRecoveryStore::create(
        NativeRecovery::fixture(),
        FileObjects::at(&archive.path().join("recovery")),
        contract.clone(),
    )
    .await
    .unwrap();
    let owner = store.acquire().await.unwrap();
    let mut runtime = Runtime::from_fixture(fixture_with_fence(Some(&owner)).await).await;
    let original = gateway_answer(&mut runtime).await;
    // The queue still has its own copies, which the planner needs without an archive.
    commit_ready(&runtime, &store, &owner, &contract).await;
    assert!(runtime.enroll().await);
    let job = runtime.take_focus().await;
    let Outcome::FocusedComplete { result: capture } = runtime.execute(&job).await.outcome else { panic!() };
    let delivery = runtime.fixture.outbox.delivery();
    let answer = delivery.prepare(&capture.capture.observation_id, contract.clone(), vec![]).await.unwrap();
    let previous = store.checkpoint_head().await.unwrap();
    let answer = stage_and_commit(&store, &owner, previous.as_deref(), &answer).await.unwrap();

    let directory = tempfile::tempdir().unwrap();
    let mut cold = cold_start(directory.path(), &store, &owner, &answer.manifest().range_id).await;
    let question = SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory);
    let incident = async |outbox: &Outbox| {
        let page = outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 2).await.unwrap();
        page.checkpoints[0].episodes.iter().find(|episode| episode.id == original.id).unwrap().clone()
    };
    assert!(incident(&cold).await.source_reads.get(question).unwrap().needs_admission());

    let policies = runtime.policies();
    assert_eq!(analyze_pending(&mut cold, &policies, &CancellationToken::new(), 10, Some(&store)).await.unwrap(), 1);
    let ended = incident(&cold).await;
    assert_eq!(
        ended.source_reads.get(question).unwrap().state,
        SourceReadStageState::Stopped { issue: DiagnosticAnalysisIssue::EvidenceUnavailable }
    );
    assert_eq!(ended.report, original.report);
    let refused = (("saved-source".to_owned(), DiagnosisRefusal::HistoryMissing), 1);
    assert_eq!(cold.delivery().newest_refusals(), [refused].into());
    assert_eq!(analyze_pending(&mut cold, &policies, &CancellationToken::new(), 10, Some(&store)).await.unwrap(), 0);
}

/// A new process has nothing but the archive, and there the capture that led to the question is gone or damaged. The start
/// doesn't look for it. Without it the answer can't be used, so the question ends and its incident says why.
#[tokio::test]
async fn an_answer_ends_its_question_if_the_archive_has_lost_what_the_question_started_from() {
    for is_gone in [true, false] {
        let archive = Archive::new().await;
        let mut runtime = Runtime::from_fixture(fixture_with_fence(Some(&archive.owner)).await).await;
        let original = gateway_answer(&mut runtime).await;
        assert!(runtime.enroll().await);
        let job = runtime.take_focus().await;
        let intent = runtime.fixture.journal.focused_intent(&job.key).await.unwrap().unwrap();
        let DiagnosticFocus::SourceRead { focus } = &intent.focus else { panic!("{:?}", intent.focus) };
        let started_from = &focus.prerequisite.observation().unwrap().capture.observation_id;
        let Outcome::FocusedComplete { result } = runtime.execute(&job).await.outcome else { panic!("no answer") };
        let archived = archive.acknowledge(&mut runtime).await;
        let origin = format!("ranges/{}.json", archived[started_from].manifest().range_id);
        if is_gone {
            archive.blobs.lose(&origin)
        } else {
            archive.blobs.damage(&origin)
        }

        let reads = archive.blobs.reads_of(&origin);
        let directory = tempfile::tempdir().unwrap();
        let answer = &archived[&result.capture.observation_id].manifest().range_id;
        let mut cold = cold_start(directory.path(), &archive.store, &archive.owner, answer).await;
        assert_eq!(archive.blobs.reads_of(&origin), reads, "the start doesn't wait for it");

        drain_pending(&mut cold, &runtime.policies(), &CancellationToken::new(), Some(&archive.store)).await.unwrap();
        let incident = open_incidents(&cold).await.into_iter().find(|incident| incident.id == original.id).unwrap();
        let stage = incident.source_reads.get(focus.question).unwrap();
        let ended = SourceReadStageState::Stopped { issue: DiagnosticAnalysisIssue::EvidenceUnavailable };
        assert_eq!(stage.state, ended, "gone: {is_gone}");
        assert_eq!(incident.report, original.report, "gone: {is_gone}");
        let refused = (("saved-source".to_owned(), DiagnosisRefusal::HistoryMissing), 1);
        assert_eq!(cold.delivery().newest_refusals(), [refused].into(), "gone: {is_gone}");
    }
}

pub(in crate::collector::fleet::investigations::tests) async fn archive_ready(
    runtime: &mut Runtime,
    store: &ObjectRecoveryStore,
    fence: &Fence,
    contract: &Contract,
) -> std::collections::BTreeMap<String, CommittedRange> {
    let mut archived = std::collections::BTreeMap::new();
    for committed in commit_ready(runtime, store, fence, contract).await {
        runtime.fixture.outbox.delivery().mark_archived(&committed).await.unwrap();
        archived.insert(committed.manifest().capture.observation_id.clone(), committed);
    }
    archived
}

/// Commit every ready capture to recovery in capture order, without the local acknowledgement.
pub(in crate::collector::fleet::investigations::tests) async fn commit_ready(
    runtime: &Runtime,
    store: &ObjectRecoveryStore,
    fence: &Fence,
    contract: &Contract,
) -> Vec<CommittedRange> {
    let mut entries = runtime.fixture.outbox.status(100, None).await.unwrap().entries;
    entries.sort_by_key(|entry| entry.capture.revision.as_ref().unwrap().sequence.parse::<u64>().unwrap());
    let mut ranges = Vec::new();
    for entry in entries.into_iter().filter(|entry| entry.state == OutboxCaptureState::Ready) {
        let prepared = runtime
            .fixture
            .outbox
            .delivery()
            .prepare(&entry.capture.observation_id, contract.clone(), vec![])
            .await
            .unwrap();
        let head = store.checkpoint_head().await.unwrap();
        ranges.push(stage_and_commit(store, fence, head.as_deref(), &prepared).await.unwrap());
    }
    ranges
}

#[tokio::test]
async fn archived_quiet_result_releases_its_one_capture_pin_and_charge_after_history_and_queue_acknowledgements() {
    let archive = tempfile::tempdir().unwrap();
    let contract = Contract::new(
        "pipeline".into(),
        "one".into(),
        "file:source-read-retirement".into(),
        digest(b"source-read-retirement-schema"),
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
    let mut runtime = Runtime::from_fixture(fixture_with_fence(Some(&owner)).await).await;
    gateway_answer(&mut runtime).await;
    runtime.fifteen_quiet_minutes().await;
    assert!(runtime.enroll().await);
    let job = runtime.take_focus().await;
    let result = runtime.execute(&job).await;
    let Outcome::FocusedComplete { result: capture } = result.outcome else { panic!() };
    runtime.finish(Outcome::FocusedComplete { result: capture.clone() }).await;
    let policies = runtime.policies();
    assert_eq!(
        analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await.unwrap(),
        1
    );
    runtime.reconcile().await;
    assert!(runtime.fixture.outbox.investigation_parent_keys().await.unwrap().is_empty());
    // A later genuine quiet baseline advances the working-set head; immutable history retains the answer.
    runtime.complete_empty_baseline().await;
    let archived = archive_ready(&mut runtime, &store, &owner, &contract).await;
    let result = &archived[&capture.capture.observation_id];
    assert!(runtime.fixture.outbox.delivery().evict(result).await.unwrap());
    assert_eq!(
        runtime.fixture.outbox.diagnostic_input_state(&capture, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap(),
        DiagnosticInputState::Missing
    );
    let charged = runtime.fixture.outbox.status(100, None).await.unwrap().charged_bytes;
    // Eviction reports settled absence, including an already absent capture; it is not a deletion counter.
    assert!(runtime.fixture.outbox.delivery().evict(result).await.unwrap());
    assert!(
        !runtime
            .fixture
            .outbox
            .status(100, None)
            .await
            .unwrap()
            .entries
            .iter()
            .any(|entry| entry.capture == capture.capture)
    );
    assert_eq!(runtime.fixture.outbox.status(100, None).await.unwrap().charged_bytes, charged);
    let retained = load_diagnostic_input(&store, &result.manifest().range_id).await.unwrap();
    assert_eq!(retained.range().manifest().capture, capture.capture);
    assert!(retained.range().manifest().source.observation.execution_context().is_some());
}
