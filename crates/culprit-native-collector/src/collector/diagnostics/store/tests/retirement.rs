use super::*;
use crate::collector::delivery::diagnostic_recovery::load_diagnostic_checkpoint;
use crate::collector::delivery::diagnostic_recovery::load_diagnostic_input;
use crate::collector::delivery::object_store::{NativeRecovery, ObjectRecoveryStore, files::FileObjects};
use crate::collector::outbox::{
    Outbox,
    records::{queue, registration::SynthesisRegistration},
};
use culprit_core::evidence::CommittedRange;
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::heads::capture_reference;
use culprit_evidence::delivery::mutations::Fence;
use culprit_model::{
    CaptureIdentity, ComponentVersion,
    error_detail::{DeliveryProblem, OutboxProblem},
    plan::digest,
};
use culprit_protocol::{
    DiagnosticAnalysisStatus, DiagnosticLifecycle, DiagnosticRecoveryProof, OutboxLimits,
    collector_fleet::DiagnosticAnalysisIssue,
};

struct Fixture {
    root: tempfile::TempDir,
    files: Files,
    store: ObjectRecoveryStore,
    owner: Fence,
    contract: Contract,
    head: Option<String>,
}
impl Fixture {
    async fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let contract = Contract::new("pipeline".into(), "shard".into(), "file:test".into(), digest(b"schema")).unwrap();
        let store = ObjectRecoveryStore::create(
            NativeRecovery::fixture(),
            FileObjects::at(&root.path().join("recovery")),
            contract.clone(),
        )
        .await
        .unwrap();
        let owner = store.acquire().await.unwrap();
        let mut files = Files::create_remote(
            crate::collector::capture::test_capture_admission(),
            &root.path().join("outbox"),
            OutboxLimits::default(),
            store.id(),
        )
        .unwrap();
        files.recover().unwrap();
        files.begin_remote_epoch(&owner, 0).unwrap();
        Self { root, files, store, owner, contract, head: None }
    }
    async fn archive(&mut self, capture: &CaptureIdentity, acknowledge: bool) -> CommittedRange {
        let prepared = self.files.prepare_delivery(&capture.observation_id, self.contract.clone(), vec![]).unwrap();
        let committed = stage_and_commit(&self.store, &self.owner, self.head.as_deref(), &prepared).await.unwrap();
        self.head = Some(committed.manifest().range_id.clone());
        if acknowledge {
            self.files.mark_archived(&committed).unwrap();
        }
        committed
    }
    async fn native(&mut self, rows: Vec<ActivityObservation>, second: u32) -> (DiagnosticInput, CommittedRange) {
        let capture = baseline(&mut self.files, rows, true, second);
        let input = self.files.diagnostic_input(&capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).unwrap();
        let committed = self.archive(&capture, true).await;
        (input, committed)
    }
    async fn derive(&mut self, input: DiagnosticInput, update: DiagnosticUpdate, acknowledge: bool) -> CommittedRange {
        let capture = self.files.commit_diagnostics(input, update).unwrap();
        self.archive(&capture, acknowledge).await
    }
    async fn restarted(self) -> Self {
        let Self { root, files, store, owner, contract, head } = self;
        drop(files);
        drop(owner);
        let owner = store.acquire().await.unwrap();
        let high = store.diagnostic_heads(None, 1).await.unwrap().high_sequence;
        let mut files =
            Files::open(crate::collector::capture::test_capture_admission(), &root.path().join("outbox")).unwrap();
        files.recover().unwrap();
        files.begin_remote_epoch(&owner, high).unwrap();
        Self { root, files, store, owner, contract, head }
    }
    fn count(&self, table: &str) -> u32 {
        let sql = match table {
            "inputs" => "SELECT count(*) FROM diagnostic_inputs",
            "steps" => "SELECT count(*) FROM diagnostic_steps",
            _ => panic!("known diagnostic metadata table"),
        };
        self.files.journal.test_conn().query_row(sql, [], |row| row.get(0)).unwrap()
    }
    fn metadata_charge(&self, id: &str) -> Option<u64> {
        self.files
            .journal
            .test_conn()
            .query_row("SELECT charged_bytes FROM diagnostic_inputs WHERE observation_id=?1", [id], |row| {
                row.get::<_, i64>(0).map(|bytes| u64::try_from(bytes).expect("nonnegative metadata charge"))
            })
            .optional()
            .unwrap()
    }
    async fn recovered(&self, committed: &CommittedRange) -> RestoredInput {
        let recovered = load_diagnostic_input(&self.store, &committed.manifest().range_id).await.unwrap();
        let (range, rows) = recovered.into_parts();
        RestoredInput {
            store_id: self.store.id().into(),
            parent: capture_reference(range.manifest()).unwrap(),
            source: range.manifest().source.clone(),
            investigation: range.manifest().investigation.clone(),
            connection: "fixture".into(),
            rows,
        }
    }
    async fn cache(&mut self, committed: &CommittedRange) {
        let recovered = self.recovered(committed).await;
        self.files.cache_diagnostic_evidence(recovered).unwrap();
        self.files.release_evidence().unwrap();
    }
    /// From now on every capture waits for its analysis.
    fn expect_analysis(&mut self) {
        let analyzer = ComponentVersion { component: "checks".into(), version: Some("1".into()), revision: None };
        let registration = SynthesisRegistration::new(analyzer, "rules", None).unwrap();
        self.files.register_synthesis(&registration, |_| Ok(())).unwrap();
    }
    fn analysis_ended(&mut self, committed: &CommittedRange) {
        let id = committed.manifest().capture.observation_id.clone();
        self.files
            .journal
            .with_accounted_tx(|tx| {
                let expected = queue::registration(tx)?.unwrap();
                let job = queue::next::<()>(tx, &expected, &[], |_| Ok(()))?.unwrap();
                assert_eq!(job.primary.capture.observation_id, id, "the oldest analysis runs first");
                queue::failed(tx, &job, culprit_model::ErrorCode::Internal)
            })
            .unwrap();
    }
    /// The original, as much again, and what a diagnosis and a connection record may add don't fit.
    fn needs_room(&mut self) {
        self.files.journal.set_limits(&OutboxLimits { max_captures: 3, ..OutboxLimits::default() }).unwrap();
        self.files.next_eviction(1).unwrap();
        self.files.journal.set_limits(&OutboxLimits::default()).unwrap();
    }
    fn may_leave(&mut self, committed: &CommittedRange) -> bool {
        let id = &committed.manifest().capture.observation_id;
        self.files.next_eviction(100).unwrap().iter().any(|capture| capture.observation_id == *id)
    }
}

/// The archive is often faster than the analysis, and an incident can stay open for many samples.
#[tokio::test]
async fn the_original_of_an_incident_stays_until_its_last_revision_is_analyzed() {
    let mut fixture = Fixture::new().await;
    fixture.expect_analysis();
    let (input, original) = fixture.native(vec![activity("42")], 0).await;
    let opening = start(&input);
    let mut episode = opening.checkpoint.episodes[0].clone();
    let opened = fixture.derive(input, opening, true).await;
    fixture.analysis_ended(&original);
    assert!(!fixture.may_leave(&original), "the first revision is not analyzed yet");
    fixture.analysis_ended(&opened);
    assert!(!fixture.may_leave(&original), "the incident is still open");

    let mut fixture = fixture.restarted().await;
    fixture.expect_analysis();
    let (input, cleared) = fixture.native(vec![], 1).await;
    let open = episode.clone();
    episode.lifecycle = DiagnosticLifecycle::Resolved;
    episode.recovery = Some(DiagnosticRecoveryProof::CompleteScope { capture: input.parent.clone() });
    episode.analysis = DiagnosticAnalysisStatus::Unresolved;
    episode.issue = Some(DiagnosticAnalysisIssue::NativeContextGone);
    let ending = update(&input, vec![after(&open, episode)], "ended");
    assert!(ending.checkpoint.episodes.is_empty());
    let ended = fixture.derive(input, ending, true).await;
    fixture.analysis_ended(&cleared);
    assert!(!fixture.may_leave(&original), "the last revision is not analyzed yet");
    fixture.analysis_ended(&ended);
    assert!(fixture.may_leave(&original));
}

#[tokio::test]
async fn the_original_of_an_open_incident_leaves_when_the_queue_needs_its_room() {
    let mut fixture = Fixture::new().await;
    let (input, original) = fixture.native(vec![activity("42")], 0).await;
    let opening = start(&input);
    fixture.derive(input, opening, true).await;
    assert!(!fixture.may_leave(&original));
    fixture.needs_room();
    assert!(fixture.may_leave(&original));
}

/// The message says to go on with the old limits until the archive has made room. So the archive must be able to.
#[tokio::test]
async fn limits_below_what_open_incidents_hold_are_refused_and_let_go_of_it() {
    let mut fixture = Fixture::new().await;
    let (input, original) = fixture.native(vec![activity("42")], 0).await;
    let opening = start(&input);
    fixture.derive(input, opening, true).await;
    assert!(!fixture.may_leave(&original));
    fixture.native(vec![], 1).await;

    let Fixture { root, files, store, owner, contract, head } = fixture;
    drop(files);
    let path = root.path().join("outbox");
    let mut outbox = Outbox::open(crate::collector::capture::test_capture_admission(), &path).unwrap();
    let held = outbox.status(1, None).await.unwrap().captures;
    let lower = OutboxLimits { max_captures: held - 1, ..OutboxLimits::default() };
    let refused = outbox.set_limits(&lower).await.unwrap_err();
    assert_eq!(refused.diagnostic().unwrap().locator_in_test(), Some("outbox.limits.finish_the_queue"));
    drop(outbox);
    let files = Files::open(crate::collector::capture::test_capture_admission(), &path).unwrap();
    let mut fixture = Fixture { root, files, store, owner, contract, head }.restarted().await;
    assert!(fixture.may_leave(&original));
}

#[tokio::test]
async fn replay_and_one_sealed_checkpoint_are_charged_until_their_own_retirement() {
    let mut fixture = Fixture::new().await;
    let (input, _) = fixture.native(vec![activity("42")], 0).await;
    let update = start(&input);
    assert_eq!(update.checkpoint.episodes.len(), 1);
    let committed = fixture.derive(input, update.clone(), false).await;
    let receipt = capture_reference(committed.manifest()).unwrap();
    let receipt_bytes = serde_json::to_vec(&receipt).unwrap().len() as u64;
    const SHA256_HEX_BYTES: u64 = 64;
    let checkpoint = serde_json::to_vec(&update.checkpoint).unwrap().len() as u64 + receipt_bytes + SHA256_HEX_BYTES;
    let replay = serde_json::to_vec(&update).unwrap().len() as u64;
    let retained = |files: &Files| {
        let status = files.status(10, None).unwrap();
        status.charged_bytes
            - status.entries.iter().map(|entry| entry.charged_bytes).sum::<u64>()
            - files.journal.with_conn(super::super::journal::input_bytes).unwrap()
    };
    assert_eq!(retained(&fixture.files), checkpoint + replay + receipt_bytes);
    fixture.files.mark_archived(&committed).unwrap();
    assert_eq!(retained(&fixture.files), checkpoint + receipt_bytes);

    let head = fixture.store.diagnostic_heads(None, 1).await.unwrap().heads.remove(0);
    let mut cold = Files::create_remote(
        crate::collector::capture::test_capture_admission(),
        &fixture.root.path().join("checkpoint-only"),
        OutboxLimits::default(),
        fixture.store.id(),
    )
    .unwrap();
    cold.recover().unwrap();
    for _ in 0..2 {
        cold.restore_diagnostic_checkpoint(load_diagnostic_checkpoint(&fixture.store, &head).await.unwrap()).unwrap();
        assert_eq!(cold.status(1, None).unwrap().charged_bytes, checkpoint);
    }
}

#[tokio::test]
async fn archived_metadata_stays_bounded_across_restarts_without_closing_an_unknown_older_input() {
    let mut fixture = Fixture::new().await;
    let (older, older_commit) = fixture.native(vec![], 0).await;
    let mut first_replay = None;
    let mut latest_replay = None;
    for cycle in 0..72 {
        let (input, native) = fixture.native(vec![], 1).await;
        let update = update(&input, vec![], &format!("quiet-{cycle}"));
        let derived = fixture.derive(input.clone(), update.clone(), true).await;
        assert!(fixture.files.evict(&native).unwrap());
        if first_replay.is_none() {
            first_replay = Some((input.clone(), update.clone()));
        }
        latest_replay = Some((input, update, derived.manifest().capture.clone()));
        assert_eq!(fixture.count("steps"), 1, "only the current compact retry receipt remains");
        assert_eq!(fixture.count("inputs"), 2, "the pending older actor and current head input remain");
        assert!(!fixture.files.evict(&older_commit).unwrap());
        if cycle % 12 == 11 {
            fixture = fixture.restarted().await;
        }
    }
    let (input, update, capture) = latest_replay.unwrap();
    assert_eq!(fixture.files.commit_diagnostics(input, update).unwrap(), capture);
    let (input, update) = first_replay.unwrap();
    let before = fixture.files.status(10, None).unwrap().captures;
    assert!(fixture.files.commit_diagnostics(input, update).is_err(), "compacted retries never allocate a duplicate");
    assert_eq!(fixture.files.status(10, None).unwrap().captures, before);
    let full_updates: u32 = fixture
        .files
        .journal
        .test_conn()
        .query_row("SELECT count(*) FROM diagnostic_steps WHERE update_json IS NOT NULL", [], |row| row.get(0))
        .unwrap();
    assert_eq!(full_updates, 0);
    assert!(fixture.store.diagnostic_input_pending(&older.parent, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap());
    let cold_path = fixture.root.path().join("never-local");
    let mut cold = Outbox::create_remote(
        crate::collector::capture::test_capture_admission(),
        &cold_path,
        OutboxLimits::default(),
        fixture.store.id(),
    )
    .unwrap();
    cold.recover().await.unwrap();
    let head = fixture.store.diagnostic_heads(None, 1).await.unwrap().heads.remove(0);
    cold.restore_diagnostics(load_diagnostic_checkpoint(&fixture.store, &head).await.unwrap()).await.unwrap();
    cold.restore_diagnostic_input(
        "fixture",
        load_diagnostic_input(&fixture.store, &older_commit.manifest().range_id).await.unwrap(),
        &fixture.store,
    )
    .await
    .unwrap();
    assert_eq!(cold.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap().parent, older.parent);
    assert!(
        older.parent.capture.revision.as_ref().unwrap().owner_epoch.parse::<u64>().unwrap() < fixture.owner.epoch()
    );
    let pages: u32 =
        fixture.files.journal.test_conn().pragma_query_value(None, "page_count", |row| row.get(0)).unwrap();
    assert!(pages < 256, "quiet archived history reuses bounded SQLite metadata pages");
}

#[tokio::test]
async fn archive_acknowledgement_compacts_only_committed_results_and_preserves_the_current_retry_receipt() {
    let mut fixture = Fixture::new().await;
    let (input, native) = fixture.native(vec![], 0).await;
    let update = update(&input, vec![], "initial");
    let capture = fixture.files.commit_diagnostics(input.clone(), update.clone()).unwrap();
    let committed = fixture.archive(&capture, false).await;
    let json: Option<String> = fixture
        .files
        .journal
        .test_conn()
        .query_row(
            "SELECT update_json FROM diagnostic_steps WHERE observation_id=?1",
            [&capture.observation_id],
            |row| row.get(0),
        )
        .unwrap();
    assert!(json.is_some(), "a remote commit without local acknowledgement retains its recovery intent");
    fixture.files.mark_archived(&committed).unwrap();
    assert_eq!(fixture.files.commit_diagnostics(input.clone(), update.clone()).unwrap(), capture);
    assert!(fixture.files.evict(&native).unwrap());
    fixture = fixture.restarted().await;
    assert_eq!(fixture.files.commit_diagnostics(input, update).unwrap(), capture);
    assert_eq!(fixture.count("steps"), 1);
    let json: Option<String> = fixture
        .files
        .journal
        .test_conn()
        .query_row(
            "SELECT update_json FROM diagnostic_steps WHERE observation_id=?1",
            [&capture.observation_id],
            |row| row.get(0),
        )
        .unwrap();
    assert!(json.is_none());
}

/// Rows that take exactly this many bytes in the queue.
async fn sample_of(bytes: usize) -> (Fixture, RestoredInput) {
    let mut fixture = Fixture::new().await;
    let (_, native) = fixture.native(vec![activity("42")], 0).await;
    let mut sample = fixture.recovered(&native).await;
    let (_, row) = sample.rows.remove(0);
    let rows = |lengths: &[usize]| {
        lengths
            .iter()
            .enumerate()
            .map(|(ordinal, length)| {
                let TelemetryRecord::Activity(mut observation) = row.record.clone() else { panic!() };
                observation.command = Some("C".repeat(*length));
                let record = TelemetryRecord::Activity(observation);
                (ordinal as u32, ExportedRecord::new(&sample.source, &row.capture, record).unwrap())
            })
            .collect::<Vec<_>>()
    };
    const LONGEST: usize = 60;
    let size = |rows: &[(u32, ExportedRecord)]| serde_json::to_vec(rows).unwrap().len();
    // The later rows have longer ordinals.
    let mut lengths = vec![1; bytes / (size(&rows(&[1])) + 8)];
    let mut missing = bytes - size(&rows(&lengths));
    for length in &mut lengths {
        let more = missing.min(LONGEST - *length);
        (*length, missing) = (*length + more, missing - more);
    }
    assert_eq!(missing, 0);
    let rows = rows(&lengths);
    assert_eq!(size(&rows), bytes);
    let count = u32::try_from(rows.len()).unwrap();
    sample.rows = rows;
    let SourceObservation::Activity { snapshot, .. } = &mut sample.source.observation else { panic!("no activity") };
    (snapshot.native_rows, snapshot.observations, snapshot.coverage.records) = (count, count, count);
    (fixture, sample)
}

/// The start goes on without such a sample, and a question without such evidence. It never fits, so nobody waits.
#[tokio::test]
async fn a_sample_with_more_bytes_than_the_queue_takes_back_is_an_object_that_is_too_large() {
    for (bytes, fits) in
        [(MAX_RESTORED_INPUT_BYTES - 1, true), (MAX_RESTORED_INPUT_BYTES, true), (MAX_RESTORED_INPUT_BYTES + 1, false)]
    {
        let (fixture, sample) = sample_of(bytes).await;
        for evidence in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let mut cold = Files::create_remote(
                crate::collector::capture::test_capture_admission(),
                &directory.path().join("outbox"),
                OutboxLimits::default(),
                fixture.store.id(),
            )
            .unwrap();
            cold.recover().unwrap();
            let restored = if evidence {
                cold.cache_diagnostic_evidence(sample.clone())
            } else {
                cold.restore_diagnostic_input(sample.clone())
            };
            assert_eq!(restored.is_ok(), fits, "{bytes} {evidence} {restored:?}");
            if let Err(error) = restored {
                assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Capacity)));
                assert_eq!(cold.status(1, None).unwrap().charged_bytes, 0);
            }
        }
    }
}

#[tokio::test]
async fn a_stale_pending_proof_cannot_install_work_after_metadata_retirement() {
    let mut fixture = Fixture::new().await;
    let (first, native) = fixture.native(vec![], 0).await;
    fixture.derive(first.clone(), update(&first, vec![], "first"), true).await;
    assert!(fixture.files.evict(&native).unwrap());
    let stale_generation = fixture.files.journal.with_conn(super::super::retirement::generation).unwrap();
    let (second, native_second) = fixture.native(vec![], 1).await;
    fixture.derive(second.clone(), update(&second, vec![], "second"), true).await;
    assert!(fixture.files.evict(&native_second).unwrap());
    assert!(fixture.files.journal.with_conn(super::super::retirement::generation).unwrap() > stale_generation);
    let restored = fixture.recovered(&native).await;
    let step = fixture.files.restore_diagnostic_input_at_generation(restored, stale_generation).unwrap();
    assert!(matches!(step, HistoryStep::Stale(_)));
    assert!(fixture.files.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).unwrap().is_none());
    let Fixture { root, files, store, owner: _owner, .. } = fixture;
    drop(files);
    let mut outbox =
        Outbox::open(crate::collector::capture::test_capture_admission(), &root.path().join("outbox")).unwrap();
    outbox.recover().await.unwrap();
    outbox
        .restore_diagnostic_input(
            "fixture",
            load_diagnostic_input(&store, &native.manifest().range_id).await.unwrap(),
            &store,
        )
        .await
        .unwrap();
    assert!(
        outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().is_none(),
        "authoritative acknowledgement forbids replay after restart"
    );
}

#[tokio::test]
async fn acknowledged_evidence_cache_reclaims_its_charge_once_without_becoming_pending() {
    let mut fixture = Fixture::new().await;
    let (first, native) = fixture.native(vec![activity("42")], 0).await;
    let original = first.rows[0].reference.clone();
    // This evidence-only cache belongs to a separate cold namespace and owns no queued analysis obligation.
    let mut cold = Files::create_remote(
        crate::collector::capture::test_capture_admission(),
        &fixture.root.path().join("cache"),
        OutboxLimits::default(),
        fixture.store.id(),
    )
    .unwrap();
    cold.recover().unwrap();
    let recovered = load_diagnostic_input(&fixture.store, &native.manifest().range_id).await.unwrap();
    let (range, rows) = recovered.into_parts();
    cold.cache_diagnostic_evidence(RestoredInput {
        store_id: fixture.store.id().into(),
        parent: capture_reference(range.manifest()).unwrap(),
        source: range.manifest().source.clone(),
        investigation: range.manifest().investigation.clone(),
        connection: "fixture".into(),
        rows,
    })
    .unwrap();
    assert!(cold.diagnostic_reference(&original).is_ok());
    assert!(cold.status(1, None).unwrap().charged_bytes > 0);
    assert!(cold.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).unwrap().is_none());
    cold.journal.with_accounted_tx(super::super::retirement::compact).unwrap();
    assert!(cold.diagnostic_reference(&original).is_ok(), "whoever cached it hasn't read it yet");
    cold.release_evidence().unwrap();
    cold.journal.with_accounted_tx(super::super::retirement::compact).unwrap();
    assert_eq!(cold.status(1, None).unwrap().charged_bytes, 0);
    let generation = cold.journal.with_conn(super::super::retirement::generation).unwrap();
    cold.journal.with_accounted_tx(super::super::retirement::compact).unwrap();
    assert_eq!(cold.status(1, None).unwrap().charged_bytes, 0);
    assert_eq!(cold.journal.with_conn(super::super::retirement::generation).unwrap(), generation);
    assert!(
        fixture.store.diagnostic_input_pending(&first.parent, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap(),
        "cache retirement cannot acknowledge a genuine remote obligation"
    );
}

#[tokio::test]
async fn resolved_but_deferred_work_keeps_original_metadata_until_its_terminal_result_is_archived() {
    let mut fixture = Fixture::new().await;
    let (input, native) = fixture.native(vec![activity("42")], 0).await;
    let mut initial = start(&input);
    let mut episode = initial.checkpoint.episodes[0].clone();
    episode.analysis = DiagnosticAnalysisStatus::Deferred;
    episode.issue = Some(DiagnosticAnalysisIssue::CostUnqualified);
    initial = update(&input, vec![episode.clone()], "deferred");
    fixture.derive(input.clone(), initial.clone(), true).await;
    assert!(!fixture.files.evict(&native).unwrap());
    fixture.needs_room();
    assert!(fixture.files.evict(&native).unwrap());
    let (empty, empty_native) = fixture.native(vec![], 10).await;
    let open = episode.clone();
    episode.lifecycle = DiagnosticLifecycle::Resolved;
    episode.recovery = Some(DiagnosticRecoveryProof::CompleteScope { capture: empty.parent.clone() });
    let mut episode = after(&open, episode);
    fixture.derive(empty.clone(), update(&empty, vec![episode.clone()], "recovered-deferred"), true).await;
    fixture.needs_room();
    assert!(fixture.files.evict(&empty_native).unwrap());
    assert_eq!(
        fixture.files.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 1).unwrap().checkpoints[0].episodes,
        [episode.clone()]
    );
    assert!(
        fixture.metadata_charge(&input.parent.capture.observation_id).is_some_and(|bytes| bytes > 0),
        "Deferred evidence metadata survives verified artifact eviction with its own quota charge"
    );
    fixture.cache(&native).await;
    assert_eq!(fixture.files.diagnostic_reference(&input.rows[0].reference).unwrap().1, input.rows[0].row);
    let original_charge = fixture.metadata_charge(&input.parent.capture.observation_id).unwrap();
    assert!(original_charge > 0);
    let replay =
        fixture.files.diagnostic_input(&input.parent.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).unwrap();
    let captures = fixture.files.status(1, None).unwrap().captures;
    assert!(
        fixture.files.commit_diagnostics(replay, initial).is_err(),
        "retained first evidence cannot readmit a compacted initial revision"
    );
    assert_eq!(fixture.files.status(1, None).unwrap().captures, captures);
    fixture.cache(&empty_native).await;
    let current_charge = fixture.metadata_charge(&empty.parent.capture.observation_id).unwrap();
    assert!(current_charge > 0);
    let current =
        fixture.files.diagnostic_input(&empty.parent.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).unwrap();
    let over = episode.clone();
    episode.analysis = DiagnosticAnalysisStatus::Unresolved;
    let episode = after(&over, episode);
    let terminal = fixture.derive(current.clone(), update(&current, vec![episode], "terminal"), false).await;
    assert!(
        fixture.files.diagnostic_input(&input.parent.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).is_ok(),
        "the unarchived terminal result still owns its native inputs"
    );
    fixture.files.mark_archived(&terminal).unwrap();
    assert_eq!(fixture.metadata_charge(&input.parent.capture.observation_id), None);
    assert_eq!(fixture.metadata_charge(&empty.parent.capture.observation_id), Some(current_charge));
    assert_eq!(fixture.files.journal.with_conn(super::super::journal::input_bytes).unwrap(), current_charge);
    assert!(
        fixture.files.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 1).unwrap().checkpoints[0]
            .episodes
            .is_empty()
    );
}

#[tokio::test]
async fn interruption_of_archive_retirement_rolls_back_acknowledgement_and_retries_once_after_restart() {
    let mut fixture = Fixture::new().await;
    let (first, native) = fixture.native(vec![], 0).await;
    fixture.derive(first.clone(), update(&first, vec![], "first"), true).await;
    assert!(fixture.files.evict(&native).unwrap());
    let (next, native_next) = fixture.native(vec![], 1).await;
    // Keep the previous head until this derived result seals, then hold its archive acknowledgement.
    let derived = fixture.derive(next.clone(), update(&next, vec![], "next"), false).await;
    assert!(fixture.files.evict(&native_next).unwrap());
    // Cache an unreferenced authenticated older row so this transaction must retire metadata.
    let recovered = load_diagnostic_input(&fixture.store, &native.manifest().range_id).await.unwrap();
    let (range, rows) = recovered.into_parts();
    fixture
        .files
        .cache_diagnostic_evidence(RestoredInput {
            store_id: fixture.store.id().into(),
            parent: capture_reference(range.manifest()).unwrap(),
            source: range.manifest().source.clone(),
            investigation: range.manifest().investigation.clone(),
            connection: "fixture".into(),
            rows,
        })
        .unwrap();
    fixture.files.release_evidence().unwrap();
    let before = fixture.files.status(1, None).unwrap().charged_bytes;
    let retired_charge = fixture.metadata_charge(&first.parent.capture.observation_id).unwrap();
    let retained_charge = fixture.metadata_charge(&next.parent.capture.observation_id).unwrap();
    let metadata_before = fixture.files.journal.with_conn(super::super::journal::input_bytes).unwrap();
    assert_eq!(metadata_before, retired_charge + retained_charge);
    let generation = fixture.files.journal.with_conn(super::super::retirement::generation).unwrap();
    fixture.files.journal.test_conn().execute_batch("CREATE TRIGGER stop_retirement BEFORE DELETE ON diagnostic_inputs BEGIN SELECT RAISE(ABORT,'test-stop'); END").unwrap();
    assert!(fixture.files.mark_archived(&derived).is_err());
    assert_eq!(fixture.files.archive_range(&derived.manifest().capture.observation_id).unwrap(), None);
    assert_eq!(fixture.files.status(1, None).unwrap().charged_bytes, before);
    assert_eq!(fixture.files.journal.with_conn(super::super::retirement::generation).unwrap(), generation);
    fixture.files.journal.test_conn().execute_batch("DROP TRIGGER stop_retirement").unwrap();
    fixture = fixture.restarted().await;
    fixture.files.mark_archived(&derived).unwrap();
    fixture.files.mark_archived(&derived).unwrap();
    assert_eq!(fixture.files.journal.debts().unwrap(), 0);
    assert_eq!(fixture.metadata_charge(&first.parent.capture.observation_id), None);
    assert_eq!(fixture.metadata_charge(&next.parent.capture.observation_id), Some(retained_charge));
    assert_eq!(
        fixture.files.journal.with_conn(super::super::journal::input_bytes).unwrap(),
        metadata_before - retired_charge
    );
}

#[tokio::test]
async fn restored_input_and_pin_roll_back_together_when_the_transaction_exceeds_quota() {
    let mut fixture = Fixture::new().await;
    let (first, native) = fixture.native(vec![activity("42")], 0).await;
    let path = fixture.root.path().join("restore");
    let mut cold = Files::create_remote(
        crate::collector::capture::test_capture_admission(),
        &path,
        OutboxLimits::default(),
        fixture.store.id(),
    )
    .unwrap();
    cold.recover().unwrap();
    let recovered = load_diagnostic_input(&fixture.store, &native.manifest().range_id).await.unwrap();
    let (range, rows) = recovered.into_parts();
    let input = RestoredInput {
        store_id: fixture.store.id().into(),
        parent: capture_reference(range.manifest()).unwrap(),
        source: range.manifest().source.clone(),
        investigation: range.manifest().investigation.clone(),
        connection: "fixture".into(),
        rows,
    };
    let id = &first.parent.capture.observation_id;
    // Simulate a charge that becomes visible only after the pin is written, beyond any preflight estimate.
    cold.journal
        .test_conn()
        .execute_batch(
            "CREATE TRIGGER excess_charge AFTER INSERT ON diagnostic_pins BEGIN
           UPDATE diagnostic_inputs SET charged_bytes=9223372036854775807 WHERE observation_id=NEW.observation_id;
         END",
        )
        .unwrap();
    let error = cold.restore_diagnostic_input(input.clone()).unwrap_err();
    assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::BytesFull)));
    assert_eq!(cold.status(1, None).unwrap().charged_bytes, 0);
    assert!(!cold.journal.with_conn(|conn| capture_journal::is_pinned(conn, id)).unwrap());
    assert!(cold.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).unwrap().is_none());
    cold.journal.test_conn().execute_batch("DROP TRIGGER excess_charge").unwrap();
    drop(cold);

    let mut cold = Files::open(crate::collector::capture::test_capture_admission(), &path).unwrap();
    cold.recover().unwrap();
    cold.restore_diagnostic_input(input.clone()).unwrap();
    let charged = cold.status(1, None).unwrap().charged_bytes;
    assert!(charged > 0);
    cold.restore_diagnostic_input(input).unwrap();
    assert_eq!(cold.status(1, None).unwrap().charged_bytes, charged);
    assert!(cold.journal.with_conn(|conn| capture_journal::pins::owns_pin(conn, &format!("input:{id}"), id)).unwrap());
    assert_eq!(cold.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).unwrap().unwrap().parent, first.parent);
}

#[tokio::test]
async fn caching_an_archived_body_preserves_the_charge_for_reconciled_original_history() {
    let mut fixture = Fixture::new().await;
    let shared = crate::capture_fixtures::investigations::shared::shared_investigation_fixture();
    let capture = super::shared::seal(
        &mut fixture.files,
        CollectionRequest {
            subject: shared.investigation.intent.subject(),
            selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
            budget: Default::default(),
        },
        shared.owner_source,
        vec![shared.owner_record.record],
        None,
    );
    let id = &capture.observation_id;
    let archived = fixture.archive(&capture, true).await;
    let input = fixture.files.diagnostic_input(id, DIAGNOSTIC_CONTROLLER_VERSION).unwrap();
    let keys = input.original_evidence().unwrap().group_keys().unwrap();
    let witness = fixture.files.original_history_witness().unwrap();
    let references = fixture.files.original_group_references(&keys).unwrap();
    let before = fixture.metadata_charge(id).unwrap();
    let reconciled = fixture.files.complete_original_history(id, references, witness).unwrap().saved().unwrap();
    let history_bytes = encode(reconciled.original_history.as_ref().unwrap()).unwrap().len() as u64;
    assert_eq!(fixture.metadata_charge(id), Some(before + history_bytes));
    let recovered = load_diagnostic_input(&fixture.store, &archived.manifest().range_id).await.unwrap();
    let (_, rows) = recovered.into_parts();
    let body_bytes = encode(&rows).unwrap().len() as u64;
    fixture.cache(&archived).await;
    fixture.cache(&archived).await;
    assert_eq!(fixture.metadata_charge(id), Some(before + history_bytes + body_bytes));
    let restored = fixture.files.diagnostic_input(id, DIAGNOSTIC_CONTROLLER_VERSION).unwrap();
    assert_eq!(restored.original_history, reconciled.original_history);
    assert_eq!(restored.parent, input.parent);
}
