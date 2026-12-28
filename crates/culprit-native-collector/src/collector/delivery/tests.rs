use super::object_store::{NativeRecovery, ObjectRecoveryStore, files::FileObjects};
use super::recovery::*;
use super::sink::*;
use crate::collector::delivery::evidence::PreparedRange;
use async_trait::async_trait;
use culprit_core::evidence::CommittedRange;
use culprit_core::telemetry::*;
use culprit_evidence::delivery::contract::*;
use culprit_evidence::delivery::evidence::*;
use culprit_evidence::delivery::receipts::ReceiptPage;
use culprit_evidence::delivery::{mutations::*, recovery::*};
use culprit_model::Result;
use culprit_model::{
    CaptureIdentity, CaptureRevision,
    error_detail::DeliveryProblem,
    plan::digest,
    resources::{ResourceLimitBasis, ResourceMetricSample, ResourceStatistic, ResourceUnit},
    time::SourceContinuity,
};
use culprit_protocol::{
    CollectionBudget, DeliveryPhase, NativeRecordIdentity, REPRESENTATION_VERSION, SampleHistoryDescription,
};
use std::sync::Mutex;
pub(super) fn contract() -> Contract {
    Contract::new("pipeline".into(), "shard-0".into(), "file:warehouse".into(), digest(b"schema")).unwrap()
}
pub(super) fn prepared(root: &std::path::Path, sequence: u64) -> PreparedRange<NativeRange> {
    prepared_database(root, sequence, "db")
}
pub(super) fn prepared_database(root: &std::path::Path, sequence: u64, database: &str) -> PreparedRange<NativeRange> {
    let request = CollectionRequest {
        subject: culprit_protocol::CollectionSubject::Database,
        selection: CollectionSelection::ResourceHistory {
            from: "2020-01-01T06:00:00Z".into(),
            until: "2020-01-01T06:01:00Z".into(),
        },
        budget: CollectionBudget::default(),
    };
    let source = CollectionDescription {
        partition: culprit_protocol::SourcePartition::Target,
        target: culprit_model::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            database,
            "fixture.invalid",
            1433,
            None,
        )
        .into(),
        source: "resources".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::retained_samples(SampleHistoryDescription {
            from: "2020-01-01T06:00:00Z".into(),
            until: "2020-01-01T06:01:00Z".into(),
            observed_at: "2020-01-01T06:02:00Z".into(),
            available_from: Some("2020-01-01T05:00:00Z".into()),
            available_until: Some("2020-01-01T06:01:30Z".into()),
            expected_samples: 1,
            nominal_period_ms: Some(15000),
        }),
    };
    let capture = CaptureIdentity {
        observation_id: format!("observation-{sequence}"),
        revision: Some(CaptureRevision {
            outbox_id: "outbox".into(),
            owner_epoch: "1".into(),
            sequence: sequence.to_string(),
        }),
    };
    let directory = root.join(&capture.observation_id);
    let mut writer = crate::collector::record_verification::create(&directory, request, capture, None).unwrap();
    writer.describe(source).unwrap();
    let row = TelemetryRecord::from(ResourceMeasurement {
        replica_role: None,
        data_io_accounting: culprit_model::resources::DataIoAccounting::Unknown,
        at: "2020-01-01T06:00:15Z".into(),
        replica_id: Some("primary".into()),
        metrics: vec![ResourceMetricSample {
            key: "cpu".into(),
            unit: ResourceUnit::Percent,
            scope: culprit_model::MeasurementScope::Database,
            statistic: ResourceStatistic::Mean,
            period_ms: Some(15000),
            limit_basis: ResourceLimitBasis::DatabaseLimit,
            value: Some(12.5),
        }],
    });
    assert!(writer.write_page(0, &[row]).unwrap().is_none());
    writer.seal(0).unwrap();
    writer.confirm_source(culprit_core::telemetry::SourceCompletion::Verified).unwrap();
    let manifest = writer.finish(1).unwrap();
    crate::collector::outbox::prepare_native_range(
        &directory,
        &manifest,
        contract(),
        vec![StreamAdvance {
            stream_key: "db/resource-history".into(),
            previous: (sequence > 1).then(|| (sequence - 1).to_string()),
            next: sequence.to_string(),
        }],
    )
    .unwrap()
}
#[tokio::test]
async fn pending_commit_order_is_independent_of_how_many_distinct_native_ranges_have_been_indexed() {
    let root = tempfile::tempdir().unwrap();
    let store = ObjectRecoveryStore::create(
        NativeRecovery::fixture(),
        FileObjects::at(&root.path().join("recovery")),
        contract(),
    )
    .await
    .unwrap();
    let owner = store.acquire().await.unwrap();
    let mut head = None;
    let mut expected = vec![];
    for (sequence, database) in [(1, "db"), (2, "db"), (3, "other-database")] {
        let prepared = prepared_database(root.path(), sequence, database);
        let committed = stage_and_commit(&store, &owner, head.as_deref(), &prepared).await.unwrap();
        head = Some(committed.manifest().range_id.clone());
        expected.push(committed.manifest().range_id.clone());
    }
    let mut actual = vec![];
    let mut cursor = None;
    loop {
        let page = store.pending_ranges(cursor.as_deref(), 1, RecoveryOrder::OldestFirst).await.unwrap();
        actual.extend(page.range_ids);
        let Some(next) = page.next_cursor else {
            break;
        };
        cursor = Some(next);
    }
    assert_eq!(actual, expected);
}
pub(super) fn problem(error: culprit_model::Error) -> DeliveryProblem {
    match error.detail {
        Some(culprit_model::ErrorDetail::Delivery(problem)) => problem,
        _ => panic!("typed delivery failure"),
    }
}
#[tokio::test]
async fn payload_commit_checkpoint_reopen_and_replay_keep_original_membership() {
    let temp = tempfile::TempDir::new().unwrap();
    let prepared = prepared(temp.path(), 1);
    let store = ObjectRecoveryStore::create(
        NativeRecovery::fixture(),
        FileObjects::at(&temp.path().join("recovery")),
        contract(),
    )
    .await
    .unwrap();
    let owner = store.acquire().await.unwrap();
    let committed = stage_and_commit(&store, &owner, None, &prepared).await.unwrap();
    let again = stage_and_commit(&store, &owner, None, &prepared).await.unwrap();
    assert_eq!(committed.manifest_digest(), again.manifest_digest());
    assert_eq!(store.checkpoint("db/resource-history").await.unwrap(), Some("1".into()));
    let batch = &committed.manifest().batches[0];
    let mut records = culprit_core::evidence::RecoveryRecords::open(&store, batch).await.unwrap();
    let mut restored = Vec::new();
    while let Some(row) = records.next().await.unwrap() {
        restored.push(row);
    }
    let original = std::fs::read_to_string(prepared.batch_path(batch))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<culprit_core::telemetry::ExportedRecord>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(restored, original);
    drop(owner);
    drop(store);
    let store = ObjectRecoveryStore::open(
        NativeRecovery::fixture(),
        FileObjects::at(&temp.path().join("recovery")),
        contract(),
    )
    .await
    .unwrap();
    let recovered = reopen(&store, &committed.manifest().range_id).await.unwrap();
    assert_eq!(recovered.manifest(), committed.manifest());
    assert_eq!(store.committed_ranges().await.unwrap(), [committed.manifest().clone()]);
    assert_eq!(store.diagnostic_heads(None, 1).await.unwrap().high_sequence, 1);
}
#[tokio::test]
async fn stale_owners_and_wrong_checkpoints_cannot_advance_recovery() {
    let temp = tempfile::TempDir::new().unwrap();
    let first = prepared(temp.path(), 1);
    let second = prepared(temp.path(), 2);
    let store = ObjectRecoveryStore::create(
        NativeRecovery::fixture(),
        FileObjects::at(&temp.path().join("recovery")),
        contract(),
    )
    .await
    .unwrap();
    let owner = store.acquire().await.unwrap();
    let stale = owner.clone();
    drop(owner);
    let owner = store.acquire().await.unwrap();
    assert_eq!(problem(stage_and_commit(&store, &stale, None, &first).await.err().unwrap()), DeliveryProblem::Fenced);
    assert!(store.checkpoint_head().await.unwrap().is_none());
    assert_eq!(
        problem(stage_and_commit(&store, &owner, None, &second).await.err().unwrap()),
        DeliveryProblem::Conflict
    );
    let first = stage_and_commit(&store, &owner, None, &first).await.unwrap();
    assert_eq!(
        problem(stage_and_commit(&store, &owner, None, &second).await.err().unwrap()),
        DeliveryProblem::Conflict
    );
    stage_and_commit(&store, &owner, Some(&first.manifest().range_id), &second).await.unwrap();
    let ranges = store.committed_ranges().await.unwrap();
    let sequences = ranges.iter().map(|range| range.capture.revision.as_ref().unwrap().sequence.as_str());
    assert_eq!(sequences.collect::<Vec<_>>(), ["1", "2"]);
    assert_eq!(store.diagnostic_heads(None, 1).await.unwrap().high_sequence, 2);
}
#[tokio::test]
async fn corrupt_payloads_and_changed_destinations_never_become_dispatchable() {
    let temp = tempfile::TempDir::new().unwrap();
    let prepared = prepared(temp.path(), 1);
    let root = temp.path().join("recovery");
    let store =
        ObjectRecoveryStore::create(NativeRecovery::fixture(), FileObjects::at(&root), contract()).await.unwrap();
    let owner = store.acquire().await.unwrap();
    std::fs::write(prepared.batch_path(&prepared.manifest().batches[0]), b"corrupt\n").unwrap();
    assert_eq!(
        problem(stage_and_commit(&store, &owner, None, &prepared).await.err().unwrap()),
        DeliveryProblem::Integrity
    );
    assert!(store.committed_ranges().await.unwrap().is_empty());
    let other = Contract::new("pipeline".into(), "shard-0".into(), "file:other".into(), digest(b"schema")).unwrap();
    assert_eq!(
        problem(
            ObjectRecoveryStore::open(NativeRecovery::fixture(), FileObjects::at(&root), other).await.err().unwrap()
        ),
        DeliveryProblem::DestinationChanged
    );
}

struct ScriptedSink {
    pages: Mutex<std::collections::VecDeque<ReceiptPage>>,
}
#[async_trait]
impl TelemetrySink<NativeRange> for ScriptedSink {
    async fn validate_contract(&self, _: &Contract) -> Result<()> {
        Ok(())
    }
    async fn dispatch(&self, _: &CommittedRange, _: &DeliveryAttempt, _: &str) -> Result<Submission> {
        Ok(Submission::Unknown)
    }
    async fn receipts(&self, _: &CommittedRange, _: Option<&str>, _: u32) -> Result<ReceiptPage> {
        Ok(self.pages.lock().unwrap().pop_front().expect("bounded verification"))
    }
    async fn publish(&self, range: &VerifiedRange<NativeRange>, _: &DeliveryAttempt) -> Result<Publication> {
        Ok(Publication {
            range_id: range.committed().manifest().range_id.clone(),
            manifest_digest: range.committed().manifest_digest().into(),
        })
    }
    async fn publication_visible(&self, publication: &Publication, range: &CommittedRange) -> Result<bool> {
        Ok(publication.range_id == range.manifest().range_id && publication.manifest_digest == range.manifest_digest())
    }
}
fn sink(rows: Vec<RowReceipt>) -> ScriptedSink {
    ScriptedSink { pages: Mutex::new([ReceiptPage { rows, next_cursor: None, complete: true }].into()) }
}
#[tokio::test]
async fn equal_counts_with_substituted_or_conflicting_rows_cannot_authorize_publication() {
    let temp = tempfile::TempDir::new().unwrap();
    let prepared = prepared(temp.path(), 1);
    let store = ObjectRecoveryStore::create(
        NativeRecovery::fixture(),
        FileObjects::at(&temp.path().join("recovery")),
        contract(),
    )
    .await
    .unwrap();
    let owner = store.acquire().await.unwrap();
    let committed = stage_and_commit(&store, &owner, None, &prepared).await.unwrap();
    let receipts = committed.manifest().expected_receipts().cloned().collect::<Vec<_>>();
    let mut substituted = receipts.clone();
    substituted[0].record_id = Some(digest(b"unexpected"));
    assert_eq!(
        problem(verify(&sink(substituted), &committed, VerificationBudget::default()).await.err().unwrap()),
        DeliveryProblem::Integrity
    );
    let mut conflicting = receipts.clone();
    conflicting[0].payload_digest = digest(b"wrong mapping");
    assert_eq!(
        problem(verify(&sink(conflicting), &committed, VerificationBudget::default()).await.err().unwrap()),
        DeliveryProblem::Integrity
    );
    assert_eq!(
        problem(verify(&sink(vec![]), &committed, VerificationBudget::default()).await.err().unwrap()),
        DeliveryProblem::NotReady
    );
    let mut duplicates = receipts.clone();
    duplicates.extend(receipts);
    let sink = sink(duplicates);
    let verified = verify(&sink, &committed, VerificationBudget::default()).await.unwrap();
    let publication = sink.publish(&verified, &DeliveryAttempt::new(1).unwrap()).await.unwrap();
    assert!(sink.publication_visible(&publication, &committed).await.unwrap());
}
#[tokio::test]
async fn a_mismatched_receipt_quarantines_the_range_and_reports_the_rule() {
    use super::{committed_cache::CommittedRangeCache, driver::DeliveryDriver, journal::DeliveryJournal};
    let temp = tempfile::tempdir().unwrap();
    let prepared = prepared(temp.path(), 1);
    let id = &prepared.manifest().range_id;
    let store = ObjectRecoveryStore::create(
        NativeRecovery::fixture(),
        FileObjects::at(&temp.path().join("recovery")),
        contract(),
    )
    .await
    .unwrap();
    let owner = store.acquire().await.unwrap();
    let committed = stage_and_commit(&store, &owner, None, &prepared).await.unwrap();
    let mut receipts = committed.manifest().expected_receipts().cloned().collect::<Vec<_>>();
    receipts[0].record_id = Some(digest(b"private row canary"));
    let sink = sink(receipts);
    let journal = DeliveryJournal::create(&temp.path().join("delivery"), contract()).unwrap();
    journal.restore(&committed, super::journal::HydrationPriority::Historical, 0).await.unwrap();
    let cache = CommittedRangeCache::default();
    let driver = DeliveryDriver::new(&journal, &store, &sink, &cache, Default::default()).unwrap();
    assert_eq!(driver.step(id, &owner, 0).await.unwrap().phase, DeliveryPhase::DispatchPending);
    let waiting = driver.step(id, &owner, 1).await.unwrap();
    assert_eq!(waiting.phase, DeliveryPhase::AwaitingData);

    let result = driver.step(id, &owner, waiting.retry_at_ms.parse().unwrap()).await;
    let error = result.as_ref().unwrap_err();
    assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
    assert_eq!(error.diagnostic().unwrap().locator_in_test(), Some("delivery.receipt.matches_manifest"));
    let status = journal.status(id).await.unwrap();
    assert_eq!(status.phase, DeliveryPhase::Quarantined);
    assert_eq!(status.quarantine_rule.unwrap().to_string(), "delivery.receipt.matches_manifest");

    let health = crate::collector::health::tests::health();
    health.delivery(&result).unwrap();
    health.backlog("ADX", journal.health_reader().backlog().await.unwrap(), 1).unwrap();
    let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
    assert!(metrics.lines().any(|line| line ==
        r#"culprit_collector_failure_diagnostics_total{operation="delivery",locator="delivery.receipt.matches_manifest",class=""} 1"#));
    assert!(metrics.contains("culprit_collector_delivery_quarantined_ranges 1"));
    assert!(!metrics.contains(id));
}

#[tokio::test]
async fn incomplete_queries_mapping_nulls_and_repeated_cursors_withhold_publication() {
    let temp = tempfile::TempDir::new().unwrap();
    let prepared = prepared(temp.path(), 1);
    let store = ObjectRecoveryStore::create(
        NativeRecovery::fixture(),
        FileObjects::at(&temp.path().join("recovery")),
        contract(),
    )
    .await
    .unwrap();
    let owner = store.acquire().await.unwrap();
    let committed = stage_and_commit(&store, &owner, None, &prepared).await.unwrap();
    let mut receipts = committed.manifest().expected_receipts().cloned().collect::<Vec<_>>();
    receipts[0].critical_fields_valid = false;
    assert_eq!(
        problem(verify(&sink(receipts), &committed, VerificationBudget::default()).await.err().unwrap()),
        DeliveryProblem::Integrity
    );
    let sink =
        ScriptedSink { pages: Mutex::new([ReceiptPage { rows: vec![], next_cursor: None, complete: false }].into()) };
    assert_eq!(
        problem(verify(&sink, &committed, VerificationBudget::default()).await.err().unwrap()),
        DeliveryProblem::Integrity
    );
    let page = ReceiptPage { rows: vec![], next_cursor: Some("same".into()), complete: true };
    let sink = ScriptedSink { pages: Mutex::new([page.clone(), page].into()) };
    assert_eq!(
        problem(verify(&sink, &committed, VerificationBudget::default()).await.err().unwrap()),
        DeliveryProblem::Integrity
    );
}

#[tokio::test]
async fn a_staged_payload_lost_before_commit_cannot_advance_the_recovery_checkpoint() {
    let home = tempfile::tempdir().unwrap();
    let prepared = prepared(home.path(), 1);
    let directory = home.path().join("recovery");
    let store =
        ObjectRecoveryStore::create(NativeRecovery::fixture(), FileObjects::at(&directory), contract()).await.unwrap();
    let owner = store.acquire().await.unwrap();
    let manifest = std::sync::Arc::new(prepared.manifest().clone());
    let mut staged = Vec::new();
    for batch in &manifest.batches {
        staged.push(store.stage(&PayloadObject::from(batch), &prepared.batch_path(batch)).await.unwrap());
    }
    std::fs::remove_file(directory.join(&manifest.batches[0].object)).unwrap();
    let refused = commit_staged(&store, &owner, None, manifest, &staged).await.err().unwrap();
    assert_eq!(refused.diagnostic().and_then(|it| it.locator_in_test()), Some("evidence.recovery_object.missing"));
    assert_eq!(problem(refused), DeliveryProblem::Integrity);
    assert!(store.checkpoint_head().await.unwrap().is_none());
    assert!(store.checkpoint("db/resource-history").await.unwrap().is_none());
}

#[test]
fn expected_native_receipt_identity_and_representation_must_match_the_actual_stream() {
    use culprit_evidence::analytical::{
        catalog::PhysicalCatalog,
        test_support::{FixtureRecovery, JsonProjection},
    };

    let catalog = PhysicalCatalog::<JsonProjection>::new().unwrap();
    let original = FixtureRecovery::new("file:warehouse", &catalog).unwrap().manifest;
    let mut changed = original.clone();
    changed.batches[0].rows[0].native_key =
        NativeRecordIdentity::Operational { source: "other-source".into(), key: "other-key".into() };
    assert_eq!(problem(changed.validate().unwrap_err()), DeliveryProblem::Integrity);
    changed = original.clone();
    changed.batches[0].rows[0].native_key =
        NativeRecordIdentity::ResourceSample { at: "not-a-native-UTC-instant".into(), replica_id: None };
    assert_eq!(problem(changed.validate().unwrap_err()), DeliveryProblem::Integrity);
    changed = original;
    changed.batches[0].rows[0].key.representation_version = REPRESENTATION_VERSION + 1;
    assert_eq!(problem(changed.validate().unwrap_err()), DeliveryProblem::Integrity);
}
