use super::super::recovery::busy_recovery_probe;
use super::*;
use culprit_collector_host::outbox::room::DIAGNOSIS;
use culprit_core::evidence::CommittedRange;
use culprit_core::telemetry::{DiagnosticEpisode, DiagnosticOriginalEvidence, original_revision};
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::mutations::Fence;
use culprit_evidence::delivery::object_store::transport::{
    ObjectRead, ObjectReadTransport, ObjectTransport, ObjectWrite, WriteCondition,
};
use culprit_evidence::delivery::recovery::RecoveryRead;
use culprit_model::{CaptureIdentity, error_detail::DeliveryProblem, plan::digest};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_native_collector::collector::delivery::diagnostic_recovery::authenticate_original_history;
use culprit_native_collector::collector::delivery::object_store::{ObjectRecoveryStore, files::FileObjects};
use culprit_native_collector::collector::delivery::recovery::RecoveryStore;
use culprit_protocol::ArchiveOutbox;
use culprit_protocol::query_definitions::NativeDefinitionIdentity;
use culprit_protocol::{
    CollectionBudget, CollectionSubject, DiagnosisRefusal, DiagnosticEvidenceRef, DiagnosticLifecycle,
    MAX_DIAGNOSTIC_EPISODES, TelemetryStream, collector_fleet::ActivityPolicy,
};
use std::sync::atomic::{AtomicU32, Ordering};
use std::{collections::BTreeSet, ops::Range, sync::Arc};
use tokio_util::sync::CancellationToken;

const GROUPS: u32 = 64;
const WINDOWS: u32 = 65;
fn frame(window: u32, groups: u32) -> Frame {
    frame_of(None, window, 0..groups)
}
/// The failed statements of one hour. Without a name, they belong to the database of the fixture.
fn frame_of(database: Option<&str>, window: u32, groups: Range<u32>) -> Frame {
    let (mut source, rows) = diagnostic_original_evidence(Case::HistoryException);
    if let Some(name) = database {
        let CollectionTarget::Database(database) = &mut source.target else { panic!() };
        database.database = name.into();
        database.incarnation = Some(name.into());
    }
    let target = source.target.clone();
    let from = chrono::DateTime::parse_from_rfc3339("2020-01-01T06:00:00Z").unwrap()
        + chrono::Duration::hours(i64::from(window));
    let until = from + chrono::Duration::hours(1);
    let SourceObservation::QueryHistory(history) = &mut source.observation else { panic!() };
    history.interval.native_id = (window + 1).to_string();
    history.interval.from = from.to_rfc3339();
    history.interval.until = until.to_rfc3339();
    let owner = history.acquisition_owner.as_mut().unwrap();
    owner.observed_from = (until + chrono::Duration::seconds(1)).to_rfc3339();
    owner.observed_until = (until + chrono::Duration::seconds(2)).to_rfc3339();
    owner.target = target;
    let query = rows
        .iter()
        .find_map(|row| match row {
            TelemetryRecord::QueryDefinition(row) => Some(row.clone()),
            _ => None,
        })
        .unwrap();
    let plan = rows
        .iter()
        .find_map(|row| match row {
            TelemetryRecord::PlanDefinition(row) => Some(row.clone()),
            _ => None,
        })
        .unwrap();
    let runtime = rows
        .iter()
        .find_map(|row| match row {
            TelemetryRecord::QueryRuntime(row) => Some(row.clone()),
            _ => None,
        })
        .unwrap();
    let mut records = vec![];
    for number in groups {
        let mut query = query.clone();
        query.identity.query_id = (number + 2000).to_string();
        query.id = query.identity.definition_id(&source).unwrap();
        let mut plan = plan.clone();
        plan.identity.plan_id = (number + 500).to_string();
        plan.identity.query = query.identity.clone();
        plan.id = plan.identity.definition_id(&source).unwrap();
        plan.query_definition_id = Some(query.id.clone());
        let mut runtime = runtime.clone();
        runtime.key.native.id = (number + 1000).to_string();
        runtime.key.native.qualifiers.insert("plan_id".into(), plan.identity.plan_id.clone());
        let reference = runtime.key.references.query.as_mut().unwrap();
        reference.native = query.identity.native();
        reference.definition_id = Some(query.id.clone());
        let reference = runtime.key.references.plan.as_mut().unwrap();
        reference.native = plan.identity.native();
        reference.definition_id = Some(plan.id.clone());
        runtime.first_execution_at = Some((from + chrono::Duration::minutes(1)).to_rfc3339());
        runtime.last_execution_at = Some((until - chrono::Duration::minutes(1)).to_rfc3339());
        records.extend([
            TelemetryRecord::QueryDefinition(query),
            TelemetryRecord::PlanDefinition(plan),
            TelemetryRecord::QueryRuntime(runtime),
        ]);
    }
    assert!(source.partition_is_consistent());
    assert!(records.iter().all(TelemetryRecord::is_valid));
    Frame { source, records }
}
fn budget() -> CollectionBudget {
    CollectionBudget {
        max_queries: 2,
        max_pages: 8,
        max_snapshot_rows: 256,
        page_rows: 256,
        page_bytes: 512 * 1024,
        total_bytes: 4 * 1024 * 1024,
        ..Default::default()
    }
}
struct History {
    archive: tempfile::TempDir,
    objects: Arc<FileObjects>,
    store: ObjectRecoveryStore,
    owner: Fence,
    contract: Contract,
    harness: Harness,
}
impl History {
    async fn new() -> Self {
        let archive = tempfile::tempdir().unwrap();
        let contract = Contract::new(
            "pipeline".into(),
            "shard".into(),
            "file:original-history".into(),
            digest(b"original-history"),
        )
        .unwrap();
        let objects = FileObjects::at(&archive.path().join("recovery"));
        let store = ObjectRecoveryStore::create(objects.clone(), contract.clone()).await.unwrap();
        let owner = store.acquire().await.unwrap();
        let mut harness = Harness::with_recovery_store(Some(store.id())).await;
        harness.outbox.begin_remote_epoch(&owner, 0).await.unwrap();
        // Recovered/observed history without a current saved route gets no new native question. This control
        // retires terminal informational groups; genuinely owed/admitted questions remain bounded working data.
        harness.policies = DiagnosticPolicies::for_activity(
            "another-current-route",
            CollectionSubject::Database,
            ActivityPolicy::default(),
        )
        .unwrap();
        Self { archive, objects, store, owner, contract, harness }
    }
    async fn archive(&self, capture: &CaptureIdentity) -> CommittedRange {
        let range = self.saved_in_archive(capture).await;
        ArchiveOutbox::mark_archived(&self.harness.outbox.delivery(), &range).await.unwrap();
        range
    }
    /// The archive has it, and the queue doesn't know that yet.
    async fn saved_in_archive(&self, capture: &CaptureIdentity) -> CommittedRange {
        super::super::recovery::archive_capture(&self.harness.outbox, &self.store, &self.owner, &self.contract, capture)
            .await
    }
    /// The first incident of a capture, and the output that holds its diagnosis.
    async fn analyzed(&mut self, frame: Frame) -> (DiagnosticEpisode, CaptureIdentity) {
        let native = self.harness.capture_with_budget(frame, budget()).await;
        self.archive(&native).await;
        let cancellation = CancellationToken::new();
        let (outbox, policies) = (&mut self.harness.outbox, &self.harness.policies);
        assert_eq!(analyze_pending(outbox, policies, &cancellation, 1, Some(&self.store)).await.unwrap(), 1);
        (self.harness.revisions(&native).await.remove(0).episode, self.harness.derived_capture(&native).await)
    }
    /// Finished diagnoses of other databases that the queue still has to hand over.
    async fn others(&mut self, count: u32) -> Vec<CommittedRange> {
        let mut outputs = vec![];
        for number in 0..count {
            let (_, output) = self.analyzed(frame_of(Some(&format!("other-{number}")), 0, 0..1)).await;
            outputs.push(self.saved_in_archive(&output).await);
        }
        outputs
    }
    async fn seen_again(&mut self, groups: Range<u32>) -> CaptureIdentity {
        let mut repeated = frame_of(None, 0, groups);
        source_at(&mut repeated.source, 6);
        self.harness.capture_with_budget(repeated, budget()).await
    }
    /// The server's clock shows this second of an hour when these groups are read. The sample is diagnosed at once.
    /// The hour still goes on, because in one that is over every read has the same time: its end.
    async fn diagnosed_at(&mut self, groups: Range<u32>, second: u32) -> Vec<DiagnosticRevision> {
        let mut frame = frame_of(None, 6, groups);
        source_at(&mut frame.source, second);
        for record in &mut frame.records {
            if let TelemetryRecord::QueryRuntime(run) = record {
                run.first_execution_at = Some("2020-01-01T12:00:01Z".into());
                run.last_execution_at = Some("2020-01-01T12:00:02Z".into());
            }
        }
        let native = self.harness.capture_with_budget(frame, budget()).await;
        self.archive(&native).await;
        let cancellation = CancellationToken::new();
        let (outbox, policies) = (&mut self.harness.outbox, &self.harness.policies);
        assert_eq!(analyze_pending(outbox, policies, &cancellation, 1, Some(&self.store)).await.unwrap(), 1);
        self.harness.revisions(&native).await
    }
    async fn process(&mut self, frame: Frame) -> (CommittedRange, CommittedRange, Vec<DiagnosticRevision>) {
        let native = self.harness.capture_with_budget(frame, budget()).await;
        let source = self.archive(&native).await;
        let before = self.harness.calls.counts();
        assert_eq!(
            analyze_pending(
                &mut self.harness.outbox,
                &self.harness.policies,
                &CancellationToken::new(),
                1,
                Some(&self.store)
            )
            .await
            .unwrap(),
            1
        );
        assert_eq!(before, self.harness.calls.counts());
        let revisions = self.harness.revisions(&native).await;
        let saved = self.harness.outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 10).await.unwrap();
        assert!(saved.checkpoints.iter().all(|checkpoint| checkpoint.episodes.is_empty()));
        let capture = self.harness.outbox.status(20,None).await.unwrap().entries.into_iter().find(|entry|
            matches!(&entry.request.selection,CollectionSelection::Diagnostics{parent,..} if parent.capture==native)
        ).unwrap().capture;
        let derived = self.archive(&capture).await;
        (source, derived, revisions)
    }
}
/// One group is long finished. The other still has an open question, so it is ongoing work.
#[tokio::test]
async fn a_sample_from_a_clock_that_went_back_leaves_known_history_alone_and_the_next_one_goes_on() {
    let mut fixture = History::new().await;
    let finished = fixture.diagnosed_at(0..1, 10).await.remove(0).episode;
    assert!(fixture.harness.checkpoint().await.episodes.is_empty());
    fixture.harness.policies = Harness::new().await.policies;
    let ongoing = fixture.diagnosed_at(1..2, 20).await.remove(0).episode;
    assert_eq!(fixture.harness.checkpoint().await.episodes, std::slice::from_ref(&ongoing));

    assert!(fixture.diagnosed_at(0..2, 5).await.is_empty(), "both were seen later than this");
    assert_eq!(fixture.harness.checkpoint().await.episodes, std::slice::from_ref(&ongoing));

    let later = fixture.diagnosed_at(0..2, 30).await;
    assert_eq!(later.len(), 2);
    for before in [&finished, &ongoing] {
        let after = later.iter().map(|revision| &revision.episode).find(|after| after.id == before.id).unwrap();
        assert_eq!((&after.first, after.revision.get()), (&before.first, 2));
        assert!(after.last_seen_at > before.last_seen_at);
    }
}
#[tokio::test]
async fn more_than_4096_groups_across_intervals_archive_restart_and_reconcile_the_old_native_group() {
    assert!(GROUPS as usize * WINDOWS as usize > MAX_DIAGNOSTIC_EPISODES);
    let mut fixture = History::new().await;
    let mut prior = None;
    let mut all = BTreeSet::new();
    let mut original = None;
    for interval in 0..WINDOWS {
        let (source, derived, revisions) = fixture.process(frame(interval, GROUPS)).await;
        assert_eq!(revisions.len(), GROUPS as usize);
        for revision in revisions {
            assert!(all.insert(revision.episode.original_group_key().unwrap().unwrap()));
            assert_eq!(revision.episode.lifecycle, DiagnosticLifecycle::Uncertain);
            assert!(revision.episode.recovery.is_none());
            if original.is_none() {
                original = Some(revision.episode)
            }
        }
        if let Some((source, derived)) = prior.take() {
            assert!(fixture.harness.outbox.delivery().evict(&source).await.unwrap());
            assert!(fixture.harness.outbox.delivery().evict(&derived).await.unwrap());
        }
        prior = Some((source, derived));
    }
    assert_eq!(all.len(), GROUPS as usize * WINDOWS as usize);
    let original = original.unwrap();
    let key = original.original_group_key().unwrap().unwrap();
    let pointer = fixture.store.diagnostic_original_group(&key).await.unwrap().unwrap();
    let verified = authenticate_original_history(&fixture.store, &key, &pointer).await.unwrap();
    assert_eq!(original_revision(&verified.record().record).unwrap().episode.first, original.first);
    let History { archive, objects, store, owner, contract, mut harness } = fixture;
    drop(harness.outbox);
    drop(owner);
    let owner = store.acquire().await.unwrap();
    harness.outbox = Outbox::open(capture_admission(), &harness.path).unwrap();
    assert_eq!(harness.outbox.recover().await.unwrap().source_debts, 0);
    let high = store.diagnostic_heads(None, 1).await.unwrap().high_sequence;
    harness.outbox.begin_remote_epoch(&owner, high).await.unwrap();
    let mut fixture = History { archive, objects, store, owner, contract, harness };
    let mut repeated = frame(0, GROUPS);
    let SourceObservation::QueryHistory(history) = &mut repeated.source.observation else { panic!() };
    let owner = history.acquisition_owner.as_mut().unwrap();
    owner.observed_from = "2020-01-05T12:00:00Z".into();
    owner.observed_until = "2020-01-05T12:00:01Z".into();
    let (_, _, replayed) = fixture.process(repeated).await;
    let replayed = replayed.iter().find(|revision| revision.episode.id == original.id).unwrap();
    assert_eq!(replayed.episode.first, original.first);
    assert_eq!(replayed.episode.revision.get(), 2);
    assert_eq!(replayed.episode.analysis, original.analysis);
    assert_eq!(replayed.episode.issue, original.issue);
    assert_eq!(replayed.episode.source_reads, original.source_reads);
    assert!(replayed.episode.recovery.is_none());
    assert_eq!(fixture.harness.calls.counts(), [66, 66, 66, 66]);
}
#[tokio::test]
async fn history_that_no_archive_can_be_asked_for_rests_its_input_and_names_it() {
    let mut fixture = History::new().await;
    fixture.process(frame(0, 1)).await;
    let input = fixture.seen_again(0..1).await;
    let captures = fixture.harness.outbox.status(20, None).await.unwrap().captures;
    let (outbox, policies) = (&mut fixture.harness.outbox, &fixture.harness.policies);
    assert_eq!(analyze_pending(outbox, policies, &CancellationToken::new(), 1, None).await.unwrap(), 0);
    let told = outbox.records().take_untold();
    assert!(told.len() == 1 && told[0].piece == input.observation_id && !told[0].given_up, "{told:?}");
    assert_eq!(outbox.status(20, None).await.unwrap().captures, captures);
    let pending = outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap();
    assert_eq!(pending.parent.capture, input);
}

/// The archive answers, but it has lost what it knew about the first of two incidents, or about both.
#[tokio::test]
async fn a_sample_is_diagnosed_without_the_history_that_the_archive_lost_and_other_databases_go_on() {
    for (fault, found) in
        [("deleted pointer", 1), ("damaged pointer", 1), ("deleted diagnosis", 0), ("damaged diagnosis", 0)]
    {
        let mut fixture = History::new().await;
        let (_, original, revisions) = fixture.process(frame(0, 2)).await;
        let object = if fault.ends_with("pointer") {
            let key = revisions[0].episode.original_group_key().unwrap().unwrap();
            let pointer = fixture.store.diagnostic_original_group(&key).await.unwrap().unwrap();
            format!("diagnostic-originals/{}.json", digest(&pointer.bytes().unwrap()))
        } else {
            let mut batches = original.manifest().batches.iter();
            batches.find(|batch| batch.stream == TelemetryStream::OperationalSamples).unwrap().object.clone()
        };
        let object = fixture.archive.path().join("recovery").join(object);
        if fault.starts_with("deleted") { std::fs::remove_file(object) } else { std::fs::write(object, b"{}") }
            .unwrap();

        for second in [6, 12] {
            let mut repeated = frame(0, 2);
            source_at(&mut repeated.source, second);
            let (_, diagnosis, seen_again) = fixture.process(repeated).await;
            assert_eq!(refusals(&diagnosis), [&DiagnosisRefusal::HistoryMissing], "{fault}");
            assert_eq!(seen_again.len(), found, "{fault}: a lost incident is neither changed nor opened again");
            assert!(seen_again.iter().all(|revision| revision.episode.id == revisions[1].episode.id), "{fault}");

            let other = format!("other-{second}");
            let (_, diagnosis, opened) = fixture.process(frame_of(Some(&other), 0, 0..1)).await;
            assert_eq!((refusals(&diagnosis), opened.len()), (vec![], 1), "{fault}");
        }
    }
}
#[test]
fn canonical_answered_question_is_unchanged_after_reobserving_its_original_without_new_question_or_recovery() {
    use crate::capture_fixtures::query_compilation_followup::QueryCompilationFollowupCase;
    use crate::capture_fixtures::query_compilation_followup::query_compilation_followup_evidence;
    use crate::capture_fixtures::query_compilation_followup::query_compilation_followup_original;
    let basis = query_compilation_followup_original();
    let (_, rows) = query_compilation_followup_evidence(QueryCompilationFollowupCase::Exact);
    let terminal = rows.iter().find_map(original_revision).unwrap().episode.clone();
    assert!(matches!(
        &terminal.source_reads.get(SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory)).unwrap().state,
        SourceReadStageState::Answered { .. }
    ));
    assert!(!terminal.retained_in_checkpoint());
    let mut source = basis.source;
    source_at(&mut source, 6);
    let capture = CaptureIdentity {
        observation_id: "later-original-answer-check".into(),
        revision: terminal.first.capture.revision.clone(),
    };
    let row = ExportedRecord::new(&source, &capture, basis.original.record).unwrap();
    let reference = DiagnosticEvidenceRef::from_export(&source, &digest(b"later-original"), &row, 0).unwrap();
    let result = observe_diagnostic_original(
        &source,
        &reference.capture_ref(),
        &[DiagnosticOriginalRow { reference: &reference, record: &row.record }],
        None,
        std::slice::from_ref(&terminal),
        "2020-01-01T12:00:08Z",
    )
    .unwrap();
    assert!(result.checkpoint.episodes.is_empty());
    let [revision] = result.revisions.as_slice() else { panic!() };
    assert_eq!(revision.episode.id, terminal.id);
    assert_eq!(revision.episode.first, terminal.first);
    assert_eq!(revision.episode.source_reads, terminal.source_reads);
    assert_eq!(revision.episode.analysis, terminal.analysis);
    assert_eq!(revision.episode.issue, terminal.issue);
    assert!(revision.episode.recovery.is_none());
    assert!(result.focuses.is_empty());
}
#[test]
fn an_owed_original_question_stays_working_and_cannot_be_installed_as_retired_history() {
    use crate::capture_fixtures::query_compilation_followup::query_compilation_followup_original;
    let basis = query_compilation_followup_original();
    let owed = basis
        .episode
        .enroll_source_read(basis.focus.clone())
        .unwrap()
        .transition_source_read(&basis.focus, SourceReadStageState::Collecting)
        .unwrap();
    assert!(owed.retained_in_checkpoint());
    let checkpoint = DiagnosticCheckpoint {
        controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
        target: basis.source.target.clone(),
        input: owed.first.capture_ref(),
        watch: None,
        ended: vec![],
        episodes: vec![owed.clone()],
    };
    assert!(checkpoint.is_valid());
    let mut source = basis.source;
    source_at(&mut source, 6);
    let capture = CaptureIdentity {
        observation_id: "owed-original-next-point".into(),
        revision: owed.first.capture.revision.clone(),
    };
    let row = ExportedRecord::new(&source, &capture, basis.original.record).unwrap();
    let reference = DiagnosticEvidenceRef::from_export(&source, &digest(b"owed-original-next"), &row, 0).unwrap();
    let rows = [DiagnosticOriginalRow { reference: &reference, record: &row.record }];
    let update = observe_diagnostic_original(
        &source,
        &reference.capture_ref(),
        &rows,
        Some(&checkpoint),
        &[],
        "2020-01-01T12:00:08Z",
    )
    .unwrap();
    assert_eq!(update.checkpoint.episodes.len(), 1);
    assert_eq!(update.checkpoint.episodes[0].source_reads, owed.source_reads);
    assert!(update.checkpoint.episodes[0].retained_in_checkpoint());
    assert!(
        observe_diagnostic_original(&source, &reference.capture_ref(), &rows, None, &[owed], "2020-01-01T12:00:08Z")
            .is_err()
    );
}
#[tokio::test]
async fn an_index_pointer_to_another_actual_native_group_cannot_supply_first_identity_or_answers() {
    let mut fixture = History::new().await;
    let (_, _, revisions) = fixture.process(frame(0, 2)).await;
    let first = revisions[0].episode.original_group_key().unwrap().unwrap();
    let other = revisions[1].episode.original_group_key().unwrap().unwrap();
    assert_ne!(first, other);
    let mut pointer = fixture.store.diagnostic_original_group(&first).await.unwrap().unwrap();
    pointer.group_key = other.clone();
    assert!(authenticate_original_history(&fixture.store, &other, &pointer).await.is_err());
    assert!(fixture.harness.checkpoint().await.episodes.is_empty());
}
#[tokio::test]
async fn archive_acknowledgement_between_absence_snapshot_and_commit_defers_then_reuses_original_identity() {
    let mut fixture = History::new().await;
    let native = fixture.harness.capture_with_budget(frame(0, 1), budget()).await;
    fixture.archive(&native).await;
    assert_eq!(
        analyze_pending(
            &mut fixture.harness.outbox,
            &fixture.harness.policies,
            &CancellationToken::new(),
            1,
            Some(&fixture.store)
        )
        .await
        .unwrap(),
        1
    );
    let original = fixture.harness.revisions(&native).await.remove(0).episode;
    let key = original.original_group_key().unwrap().unwrap();
    let derived = fixture
        .harness
        .outbox
        .status(20, None)
        .await
        .unwrap()
        .entries
        .into_iter()
        .find(|entry| {
            matches!(&entry.request.selection,
            CollectionSelection::Diagnostics { parent, .. } if parent.capture == native)
        })
        .unwrap()
        .capture;
    let mut repeated = frame(0, 1);
    source_at(&mut repeated.source, 6);
    let capture = fixture.harness.capture_with_budget(repeated, budget()).await;
    let before = fixture.harness.calls.counts();
    let witness = original_history_witness(&fixture.harness.outbox).await.unwrap();
    assert!(witness.is_complete());

    // These are separate serialized owner operations in precisely the formerly unsafe order:
    // complete roster observed, archived local hint removed, then the selected key appears absent.
    fixture.archive(&derived).await;
    assert!(local_original_group(&fixture.harness.outbox, &key).await.unwrap().is_none());
    let absent = [(key, None)].into_iter().collect();
    let error =
        complete_original_history(&fixture.harness.outbox, &capture.observation_id, absent, witness).await.unwrap_err();
    assert!(matches!(error.detail, Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Conflict))));
    let pending = fixture.harness.outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap();
    assert_eq!(pending.parent.capture, capture);
    assert!(!has_original_history(&pending));
    assert!(!fixture.harness.outbox.status(20, None).await.unwrap().entries.iter().any(|entry|
        matches!(&entry.request.selection, CollectionSelection::Diagnostics { parent, .. } if parent.capture == capture)));

    // A fresh bounded reconciliation authenticates the archived body; it neither invents a first
    // occurrence nor repeats a native source call or an already terminal question.
    assert_eq!(
        analyze_pending(
            &mut fixture.harness.outbox,
            &fixture.harness.policies,
            &CancellationToken::new(),
            1,
            Some(&fixture.store)
        )
        .await
        .unwrap(),
        1
    );
    let replayed = fixture.harness.revisions(&capture).await.remove(0).episode;
    assert_eq!(replayed.id, original.id);
    assert_eq!(replayed.first, original.first);
    assert_eq!(replayed.source_reads, original.source_reads);
    assert_eq!(replayed.analysis, original.analysis);
    assert_eq!(replayed.issue, original.issue);
    assert!(replayed.recovery.is_none());
    assert_eq!(fixture.harness.calls.counts(), before);
}

#[tokio::test]
async fn a_new_committed_group_invalidates_older_absence_even_while_local_history_is_complete() {
    let mut fixture = History::new().await;
    let native = fixture.harness.capture_with_budget(frame(0, 1), budget()).await;
    let witness = original_history_witness(&fixture.harness.outbox).await.unwrap();
    assert!(witness.is_complete());
    assert_eq!(
        analyze_pending(
            &mut fixture.harness.outbox,
            &fixture.harness.policies,
            &CancellationToken::new(),
            1,
            Some(&fixture.store)
        )
        .await
        .unwrap(),
        1
    );
    let current = original_history_witness(&fixture.harness.outbox).await.unwrap();
    assert!(current.is_complete());
    assert_ne!(current, witness, "the actual new group commit must invalidate prior absence");
    let original = fixture.harness.revisions(&native).await.remove(0).episode;
    let key = original.original_group_key().unwrap().unwrap();
    let mut repeated = frame(0, 1);
    source_at(&mut repeated.source, 6);
    let capture = fixture.harness.capture_with_budget(repeated, budget()).await;
    let before = fixture.harness.calls.counts();
    let added = key.clone();
    let absent = [(key, None)].into_iter().collect();
    let error =
        complete_original_history(&fixture.harness.outbox, &capture.observation_id, absent, witness).await.unwrap_err();
    assert!(matches!(error.detail, Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Conflict))));
    let pending = fixture.harness.outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap();
    assert_eq!(pending.parent.capture, capture);
    assert!(!has_original_history(&pending));
    assert_eq!(fixture.harness.calls.counts(), before);

    // The next try finds the added group, and nothing else adds one while it runs.
    let outbox = &fixture.harness.outbox;
    let witness = original_history_witness(outbox).await.unwrap();
    let known = local_original_group(outbox, &added).await.unwrap();
    assert!(known.is_some());
    let known = [(added, known)].into_iter().collect();
    let attached = complete_original_history(outbox, &capture.observation_id, known, witness).await.unwrap();
    assert!(has_original_history(&attached));
}

/// The archive of the fixture, which can stop answering.
struct Silent {
    objects: Arc<FileObjects>,
    answers_left: AtomicU32,
    unanswered: AtomicU32,
    /// Stops the collector instead of failing the request.
    stops: Option<CancellationToken>,
}
impl Silent {
    fn new(objects: &Arc<FileObjects>, stops: Option<CancellationToken>) -> Arc<Self> {
        let (answers_left, unanswered) = (AtomicU32::new(u32::MAX), AtomicU32::new(0));
        Arc::new(Self { objects: objects.clone(), answers_left, unanswered, stops })
    }
    fn after(&self, answers: u32) {
        self.answers_left.store(answers, Ordering::SeqCst);
    }
    async fn answer(&self) -> culprit_model::Result<()> {
        let left = self.answers_left.try_update(Ordering::SeqCst, Ordering::SeqCst, |left| left.checked_sub(1));
        if left.is_ok() {
            return Ok(());
        }
        self.unanswered.fetch_add(1, Ordering::SeqCst);
        if let Some(collector) = &self.stops {
            collector.cancel();
            std::future::pending::<()>().await;
        }
        Err(DeliveryProblem::Transport.error())
    }
}
#[async_trait::async_trait]
impl ObjectReadTransport for Silent {
    async fn get(&self, key: &str) -> culprit_model::Result<Option<ObjectRead>> {
        self.answer().await?;
        self.objects.get(key).await
    }
}
#[async_trait::async_trait]
impl ObjectTransport for Silent {
    async fn put(
        &self,
        key: &str,
        bytes: Vec<u8>,
        condition: WriteCondition<'_>,
    ) -> culprit_model::Result<ObjectWrite> {
        self.answer().await?;
        self.objects.put(key, bytes, condition).await
    }
    async fn put_file(&self, key: &str, path: &std::path::Path, bytes: u64) -> culprit_model::Result<ObjectWrite> {
        self.answer().await?;
        self.objects.put_file(key, path, bytes).await
    }
}

#[tokio::test]
async fn a_silent_archive_holds_back_only_the_databases_whose_history_it_has_and_is_asked_once() {
    let mut fixture = History::new().await;
    for database in [None, Some("second")] {
        let (_, output) = fixture.analyzed(frame_of(database, 0, 0..1)).await;
        fixture.archive(&output).await;
    }
    // Its first diagnosis is still in the queue, so nothing has to be fetched.
    fixture.analyzed(frame_of(Some("local"), 0, 0..1)).await;
    let mut seen_again = vec![];
    for database in [None, Some("second"), Some("local")] {
        let mut repeated = frame_of(database, 0, 0..1);
        source_at(&mut repeated.source, 6);
        seen_again.push(fixture.harness.capture_with_budget(repeated, budget()).await);
    }
    let archive = Silent::new(&fixture.objects, None);
    let store = ObjectRecoveryStore::open(archive.clone(), fixture.contract.clone()).await.unwrap();
    archive.after(0);
    let (outbox, policies) = (&mut fixture.harness.outbox, &fixture.harness.policies);
    let cancellation = CancellationToken::new();
    for _ in 0..2 {
        analyze_pending(outbox, policies, &cancellation, 8, Some(&store)).await.unwrap();
    }
    assert_eq!(archive.unanswered.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.harness.revisions(&seen_again[2]).await.len(), 1);

    // The archive answers somebody else first.
    archive.after(u32::MAX);
    store.checkpoint_head().await.unwrap();
    let (outbox, policies) = (&mut fixture.harness.outbox, &fixture.harness.policies);
    assert_eq!(analyze_pending(outbox, policies, &cancellation, 8, Some(&store)).await.unwrap(), 2);
    for capture in &seen_again {
        assert_eq!(fixture.harness.revisions(capture).await[0].episode.revision.get(), 2, "a known incident goes on");
    }
}

/// What the queue holds of earlier incidents that it already gave to the archive: pins, and rows it copied back.
fn held(journal: &rusqlite::Connection) -> (u32, u32) {
    let held = "SELECT (SELECT count(*) FROM diagnostic_pins WHERE owner LIKE 'original-history:%'),
                       (SELECT count(*) FROM diagnostic_inputs WHERE evidence_only=1)";
    journal.query_row(held, [], |row| Ok((row.get(0)?, row.get(1)?))).unwrap()
}

/// Two incidents that only the archive still has, and a sample that sees both again.
async fn two_incidents_seen_again(fixture: &mut History) -> (Vec<DiagnosticEpisode>, CaptureIdentity) {
    let mut originals = vec![];
    for group in 0..2 {
        let (original, output) = fixture.analyzed(frame_of(None, 0, group..group + 1)).await;
        fixture.archive(&output).await;
        originals.push(original);
    }
    let capture = fixture.seen_again(0..2).await;
    (originals, capture)
}

async fn assert_both_go_on(harness: &Harness, capture: &CaptureIdentity, originals: &[DiagnosticEpisode]) {
    let revisions = harness.revisions(capture).await;
    assert_eq!(revisions.len(), originals.len());
    for original in originals {
        let now = &revisions.iter().find(|revision| revision.episode.id == original.id).unwrap().episode;
        assert_eq!((&now.first, now.revision.get()), (&original.first, 2));
        assert_eq!((&now.analysis, &now.issue), (&original.analysis, &original.issue));
        assert_eq!(now.source_reads, original.source_reads);
    }
}

/// At every answer that the diagnosis needs, the archive goes away once.
#[tokio::test]
async fn an_archive_that_goes_away_during_a_diagnosis_delays_it_and_leaves_nothing_behind() {
    let mut fixture = History::new().await;
    let (originals, capture) = two_incidents_seen_again(&mut fixture).await;
    let archive = Silent::new(&fixture.objects, None);
    let store = ObjectRecoveryStore::open(archive.clone(), fixture.contract.clone()).await.unwrap();
    let journal = rusqlite::Connection::open(fixture.harness.path.join("journal.sqlite3")).unwrap();
    let (outbox, policies) = (&mut fixture.harness.outbox, &fixture.harness.policies);
    let cancellation = CancellationToken::new();
    let before = outbox.status(1, None).await.unwrap().charged_bytes;
    let mut interruptions = 0;
    for answers in 0.. {
        archive.after(answers);
        if analyze_pending(outbox, policies, &cancellation, 1, Some(&store)).await.unwrap() == 1 {
            break;
        }
        interruptions += 1;
        assert_eq!(held(&journal), (0, 0), "after {answers} answers");
        assert_eq!(outbox.status(1, None).await.unwrap().charged_bytes, before, "after {answers} answers");
        archive.after(u32::MAX);
        store.checkpoint_head().await.unwrap();
    }
    assert!(interruptions >= 6, "a lookup and two payloads take more than {interruptions} answers");
    assert_both_go_on(&fixture.harness, &capture, &originals).await;
}

/// What a stopped collector had already copied takes the room that the diagnosis needs, so it has to give that back.
#[tokio::test]
async fn a_diagnosis_that_was_stopped_gives_its_history_back_when_the_queue_needs_the_room() {
    let mut fixture = History::new().await;
    let (originals, capture) = two_incidents_seen_again(&mut fixture).await;
    let journal = rusqlite::Connection::open(fixture.harness.path.join("journal.sqlite3")).unwrap();
    let (outbox, policies) = (&mut fixture.harness.outbox, &fixture.harness.policies);
    for answers in 1.. {
        let stop = CancellationToken::new();
        let archive = Silent::new(&fixture.objects, Some(stop.clone()));
        let store = ObjectRecoveryStore::open(archive.clone(), fixture.contract.clone()).await.unwrap();
        archive.after(answers);
        assert_eq!(analyze_pending(outbox, policies, &stop, 1, Some(&store)).await.unwrap(), 0);
        if held(&journal).0 > 0 {
            break;
        }
    }

    let status = outbox.status(1, None).await.unwrap();
    let filler = status.limits.max_bytes - DIAGNOSIS.bytes - status.charged_bytes + 1;
    let filled = journal.execute(
        "UPDATE captures SET charged_bytes=charged_bytes+?1 WHERE observation_id=?2",
        rusqlite::params![i64::try_from(filler).unwrap(), capture.observation_id],
    );
    assert_eq!(filled.unwrap(), 1);
    let settled = analyze_pending(outbox, policies, &CancellationToken::new(), 1, Some(&fixture.store)).await;
    assert_eq!(settled.unwrap(), 1);
    assert_both_go_on(&fixture.harness, &capture, &originals).await;
}

/// Enough for four tries of a history that needs a lookup and two payloads.
const OTHER_DATABASES: u32 = 12;

#[tokio::test]
async fn archiving_the_diagnoses_of_other_databases_does_not_make_this_one_start_over() {
    let mut fixture = History::new().await;
    let mut originals = vec![];
    for group in 0..2 {
        let (original, output) = fixture.analyzed(frame_of(None, 0, group..group + 1)).await;
        fixture.archive(&output).await;
        originals.push(original.id.clone());
    }
    let others = fixture.others(OTHER_DATABASES).await;
    let capture = fixture.seen_again(0..2).await;
    let History { archive: _archive, store, mut harness, .. } = fixture;
    let (recovery, reads) = busy_recovery_probe(store, harness.outbox.delivery(), others);
    let cancellation = CancellationToken::new();
    let settled = analyze_pending(&mut harness.outbox, &harness.policies, &cancellation, 1, Some(&recovery)).await;
    assert_eq!((settled.unwrap(), reads.lookups()), (1, 1), "the first try has to succeed");
    assert!(reads.taken_over() >= 3, "the archive took over an output beside the lookup and beside each payload");
    let continued = harness.revisions(&capture).await.into_iter().map(|revision| revision.episode.id.clone());
    assert_eq!(continued.collect::<BTreeSet<_>>(), originals.into_iter().collect());
}

#[tokio::test]
async fn an_incident_that_moves_to_the_archive_during_the_lookup_costs_its_input_one_more_try() {
    let mut fixture = History::new().await;
    let (_, unrelated) = fixture.analyzed(frame_of(Some("other"), 0, 0..1)).await;
    fixture.archive(&unrelated).await;
    let (original, output) = fixture.analyzed(frame_of(None, 0, 0..1)).await;
    let own = fixture.saved_in_archive(&output).await;
    // The second group is new, so the archive is asked about it.
    let capture = fixture.seen_again(0..2).await;
    let History { archive: _archive, store, mut harness, .. } = fixture;
    let (recovery, reads) = busy_recovery_probe(store, harness.outbox.delivery(), vec![own]);
    let cancellation = CancellationToken::new();
    let settled = analyze_pending(&mut harness.outbox, &harness.policies, &cancellation, 1, Some(&recovery)).await;
    assert_eq!((settled.unwrap(), reads.lookups(), reads.taken_over()), (1, 2, 1));
    let revisions = harness.revisions(&capture).await;
    assert_eq!(revisions.len(), 2);
    assert!(revisions.iter().any(|revision| revision.episode.id == original.id));
}

#[tokio::test]
async fn the_local_list_stops_proving_absence_only_once_however_much_the_archive_takes_over() {
    let mut fixture = History::new().await;
    let mut others = fixture.others(4).await;
    let capture = fixture.seen_again(0..1).await;
    let outbox = &fixture.harness.outbox;
    let pending = outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap();
    let rows = pending.original_rows();
    let evidence = DiagnosticOriginalEvidence::new(&pending.source, &pending.parent, &rows).unwrap();
    let absent = evidence.group_keys().unwrap().into_iter().map(|key| (key, None)).collect();

    // A complete list needs no question to the archive. The first output that leaves the queue ends that.
    let witness = original_history_witness(outbox).await.unwrap();
    assert!(witness.is_complete());
    ArchiveOutbox::mark_archived(&outbox.delivery(), &others.pop().unwrap()).await.unwrap();
    let moved = complete_original_history(outbox, &capture.observation_id, absent, witness).await.unwrap_err();
    assert!(matches!(moved.detail, Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Conflict))));
    assert!(!original_history_witness(outbox).await.unwrap().is_complete());

    // From here on the archive proves the absence, and it can go on taking over outputs meanwhile.
    let History { archive: _archive, store, mut harness, .. } = fixture;
    let (recovery, reads) = busy_recovery_probe(store, harness.outbox.delivery(), others);
    let cancellation = CancellationToken::new();
    let settled = analyze_pending(&mut harness.outbox, &harness.policies, &cancellation, 1, Some(&recovery)).await;
    assert_eq!((settled.unwrap(), reads.lookups(), reads.taken_over()), (1, 1, 1));
    assert!(!original_history_witness(&harness.outbox).await.unwrap().is_complete());
}

#[tokio::test]
async fn actual_reconciliation_caller_has_bounded_inline_storage_and_starts_no_native_work() {
    let mut harness = Harness::new().await;
    harness.capture_with_budget(frame(0, 1), budget()).await;
    let input = Box::new(harness.outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap());
    let cancellation = CancellationToken::new();
    let before = harness.calls.counts();
    let future = reconcile(&mut harness.outbox, input, None, &cancellation);
    assert!(
        std::mem::size_of_val(&future) <= 4096,
        "the actual owned reconciliation future must fit the standard stack"
    );
    assert!(future.await.unwrap().is_some());
    assert_eq!(harness.calls.counts(), before);
}

#[tokio::test]
async fn only_authenticated_retired_priors_supply_old_first_identity_to_a_new_revision() {
    let mut fixture = History::new().await;
    let (_, _, revisions) = fixture.process(frame(0, 1)).await;
    let original = revisions[0].episode.clone();
    let mut repeated = frame(0, 1);
    source_at(&mut repeated.source, 6);
    let capture = fixture.harness.capture_with_budget(repeated, budget()).await;
    let before = fixture.harness.calls.counts();
    let queued =
        Box::new(fixture.harness.outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap());
    let input = reconcile(&mut fixture.harness.outbox, queued, Some(&fixture.store), &CancellationToken::new())
        .await
        .unwrap()
        .unwrap();
    assert!(input.checkpoint.as_ref().unwrap().episodes.is_empty());
    assert_eq!(historical_episodes(&input).len(), 1);
    assert_eq!(historical_episodes(&input)[0].first, original.first);
    assert!(
        input.rows.iter().all(|row| row.reference != original.first),
        "the old first reference is admitted by its authenticated prior, not a later capture row"
    );
    let mut update = analyze(&input, &ActivityPolicy::default(), &chrono::Utc::now().to_rfc3339()).unwrap();
    qualify_questions(&input, &fixture.harness.policies, &mut update).unwrap();
    settle_original_observations(&input, &mut update).unwrap();

    // A caller cannot manufacture the historical inventory that admission now reuses.
    let mut edited = (*input).clone();
    let substituted = edited.rows[0].reference.clone();
    historical_episodes_mut(&mut edited)[0].first = substituted;
    let mut edited_update = update.clone();
    edited_update.historical_episodes = historical_episodes(&edited).to_vec();
    let captures = fixture.harness.outbox.status(20, None).await.unwrap().captures;
    let error = fixture.harness.outbox.commit_diagnostics(edited, edited_update).await.unwrap_err();
    assert!(matches!(error.detail, Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Conflict))));
    assert_eq!(fixture.harness.outbox.status(20, None).await.unwrap().captures, captures);
    fixture.harness.outbox.commit_diagnostics(*input, update).await.unwrap();
    let next = fixture.harness.revisions(&capture).await.remove(0).episode;
    assert_eq!(next.first, original.first);
    assert_eq!(next.id, original.id);
    assert_eq!(next.revision.get(), 2);
    assert_eq!(next.source_reads, original.source_reads);
    assert_eq!(next.analysis, original.analysis);
    assert_eq!(next.issue, original.issue);
    assert!(next.recovery.is_none());
    assert_eq!(fixture.harness.calls.counts(), before);
}

mod selected_batches;
