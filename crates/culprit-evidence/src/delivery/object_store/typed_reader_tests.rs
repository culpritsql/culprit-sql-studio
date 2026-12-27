use super::{
    KnownRoot, TypedRecoveryReader, encode,
    state::{CommitIndex, MAX_ROOT_BYTES, ROOT_KEY, Root},
    transport::{ObjectRead, ObjectReadTransport},
};
use crate::delivery::{
    contract::Contract,
    evidence::{StreamAdvance, range_id_for},
    heads::{DiagnosticCompletion, capture_reference},
    pending::{MAX_UNDIAGNOSED, MAX_UNPUBLISHED_ROWS},
    range::{RangeDomain, RangeManifest},
    recovery::{CommittedRange, RangeProof, RecoveryRead as _},
};
use async_trait::async_trait;
use culprit_model::{
    CaptureIdentity, CaptureRevision, EngineId, ErrorDetail, Result, error_detail::DeliveryProblem,
    identity::DatabaseIdentity, plan::digest,
};
use culprit_protocol::{
    CapturedRange, CollectionTarget, MAX_DIAGNOSTIC_EPISODES, ReferenceCoverage, TelemetryRange, TelemetryStream,
};
use std::{
    collections::BTreeMap,
    io::Cursor,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

#[derive(Clone, Debug, PartialEq)]
struct TestDomain;

impl RangeDomain for TestDomain {
    type Source = String;
    type Investigation = ();
    type ReadMetrics = ();

    fn streams(_: &Self::Source) -> &[TelemetryStream] {
        &[]
    }

    fn source_is_complete(source: &Self::Source) -> bool {
        source == "source"
    }

    fn target(_: &Self::Source) -> Option<&culprit_protocol::CollectionTarget> {
        None
    }

    fn logical_source_id(source: &Self::Source) -> Result<String> {
        Ok(Self::captured_range(source)?.scope_id)
    }

    fn captured_range(_: &Self::Source) -> Result<CapturedRange> {
        Ok(CapturedRange { scope_id: "c".repeat(64), range: TelemetryRange::Current })
    }

    fn validate_investigation(_: &Self::Source, _: &Self::Investigation) -> Result<()> {
        Ok(())
    }

    fn read_work_is_settled(_: &Self::ReadMetrics) -> bool {
        true
    }

    fn file_feed_advance(_: &Self::Source) -> Result<Option<StreamAdvance>> {
        Ok(None)
    }
}

struct ManifestObject {
    key: String,
    bytes: Vec<u8>,
}

#[async_trait]
impl ObjectReadTransport for ManifestObject {
    async fn get(&self, key: &str) -> Result<Option<ObjectRead>> {
        Ok((key == self.key).then(|| ObjectRead {
            etag: "etag".into(),
            bytes: self.bytes.len() as u64,
            body: Box::pin(Cursor::new(self.bytes.clone())),
        }))
    }
}

fn contract() -> Contract {
    Contract::new("pipeline".into(), "shard".into(), "store".into(), "0".repeat(64)).unwrap()
}

fn range(contract: Contract, sequence: u64) -> RangeManifest<TestDomain> {
    let sequence = sequence.to_string();
    let capture = CaptureIdentity {
        observation_id: "observation".into(),
        revision: Some(CaptureRevision { outbox_id: "outbox".into(), owner_epoch: "1".into(), sequence }),
    };
    RangeManifest {
        range_id: range_id_for(&contract, &capture).unwrap(),
        capture_manifest_sha256: "1".repeat(64),
        capture,
        contract,
        investigation: None,
        partial: None,
        source: "source".into(),
        reference_coverage: ReferenceCoverage { integrity_complete: true, complete: true, ..Default::default() },
        collected_from: "2020-01-01T00:00:00Z".into(),
        collected_until: "2020-01-01T00:00:01Z".into(),
        source_queries: 0,
        read_metrics: None,
        batches: Vec::new(),
        advances: Vec::new(),
    }
}

#[tokio::test]
async fn typed_recovery_authenticates_the_manifest_bytes_before_decoding() {
    let range = range(contract(), 2);
    let wire = serde_json::to_vec(&range).unwrap();
    let mut index = CommitIndex {
        store_id: "2".repeat(64),
        order: 1,
        range_id: range.range_id.clone(),
        manifest_digest: range.digest().unwrap(),
        high_sequence: 2,
        previous: None,
    };
    let reader = |index: &CommitIndex, bytes| {
        TypedRecoveryReader::<TestDomain>::from_namespace(
            Arc::new(ManifestObject { key: index.manifest_key(), bytes }),
            range.contract.clone(),
            index.store_id.clone(),
        )
        .unwrap()
    };
    let reopened = reader(&index, wire.clone()).manifest(&index).await.unwrap();
    assert_eq!(reopened, range);
    assert_eq!(serde_json::to_vec(&reopened).unwrap(), wire);
    assert_eq!(digest(&wire), index.manifest_digest);
    let committed =
        CommittedRange::acknowledged(Arc::new(reopened), index.store_id.clone(), index.manifest_digest.clone());
    let proof: &dyn RangeProof = &committed;
    assert_eq!(proof.contract(), &range.contract);
    assert_eq!(proof.range_id(), range.range_id);
    assert_eq!(proof.manifest_digest(), index.manifest_digest);
    assert!(proof.batches().is_empty());

    let invalid_json = b"{".to_vec();
    let error = reader(&index, invalid_json.clone()).manifest(&index).await.unwrap_err();
    assert_eq!(error.diagnostic().and_then(|d| d.locator_in_test()), Some("evidence.committed_manifest.digest"));

    index.manifest_digest = digest(&invalid_json);
    let error = reader(&index, invalid_json).manifest(&index).await.unwrap_err();
    assert_eq!(error.diagnostic().and_then(|d| d.locator_in_test()), Some("evidence.committed_manifest.header_json"));
    let mut contract = serde_json::to_value(&range.contract).unwrap();
    contract["export_format"] = serde_json::json!(92);
    let header = serde_json::to_vec(&serde_json::json!({ "contract": contract })).unwrap();
    index.manifest_digest = digest(&header);
    let error = reader(&index, header).manifest(&index).await.unwrap_err();
    assert_eq!(
        error.detail,
        Some(culprit_model::ErrorDetail::Delivery(culprit_model::error_detail::DeliveryProblem::UnsupportedSchema))
    );
}

/// An archive that commits one range after the other, and counts how often somebody asks for its root.
struct Growing {
    objects: Mutex<BTreeMap<String, Vec<u8>>>,
    roots: AtomicUsize,
}

#[async_trait]
impl ObjectReadTransport for Growing {
    async fn get(&self, key: &str) -> Result<Option<ObjectRead>> {
        self.roots.fetch_add(usize::from(key == ROOT_KEY), Ordering::SeqCst);
        Ok(self.objects.lock().unwrap().get(key).cloned().map(|bytes| ObjectRead {
            etag: "etag".into(),
            bytes: bytes.len() as u64,
            body: Box::pin(Cursor::new(bytes)),
        }))
    }
}

impl Growing {
    fn new() -> Arc<Self> {
        let mut root = Root::new(contract()).unwrap();
        (root.epoch, root.token) = (1, Some("owner".into()));
        let root = serde_json::to_vec(&root).unwrap();
        Arc::new(Self { objects: Mutex::new([(ROOT_KEY.to_owned(), root)].into()), roots: AtomicUsize::new(0) })
    }

    /// The index of a range is there from now on, and the root says so if `is_committed`.
    fn add(&self, order: u64, is_committed: bool) -> String {
        let mut objects = self.objects.lock().unwrap();
        let mut root = serde_json::from_slice::<Root>(&objects[ROOT_KEY]).unwrap();
        let range = range(contract(), order);
        let index = CommitIndex {
            store_id: root.store_id.clone(),
            order,
            range_id: range.range_id.clone(),
            manifest_digest: range.digest().unwrap(),
            high_sequence: order,
            previous: (order > 1).then(|| "3".repeat(64)),
        };
        objects.insert(index.manifest_key(), serde_json::to_vec(&range).unwrap());
        objects.insert(index.range_key(), serde_json::to_vec(&index).unwrap());
        if is_committed {
            (root.indexed_order, root.high_sequence, root.head) = (order, order, Some(index));
            objects.insert(ROOT_KEY.into(), serde_json::to_vec(&root).unwrap());
        }
        range.range_id
    }
}

#[tokio::test]
async fn an_answer_reads_the_root_once_and_again_only_for_a_range_that_is_newer() {
    let archive = Growing::new();
    let first = archive.add(1, true);
    let known = Arc::new(KnownRoot::default());
    let open = || TypedRecoveryReader::<TestDomain>::open_known(archive.clone(), contract(), known.clone());
    let roots = || archive.roots.load(Ordering::SeqCst);
    assert!(known.last_read().is_none());
    for _ in 0..3 {
        assert_eq!(open().await.unwrap().load(&first).await.unwrap().range_id, first);
    }
    let asked_once = known.last_read().unwrap();
    assert_eq!((roots(), asked_once.bytes), (1, archive.objects.lock().unwrap()[ROOT_KEY].len() as u64));

    let second = archive.add(2, true);
    let reader = open().await.unwrap();
    assert_eq!(reader.load(&first).await.unwrap().range_id, first);
    assert_eq!(roots(), 1, "what a root confirms stays confirmed");
    assert_eq!(reader.load(&second).await.unwrap().range_id, second, "it was committed while the answer was made");
    assert_eq!(reader.load(&first).await.unwrap().range_id, first);
    assert_eq!(roots(), 2);
    assert!(
        culprit_model::parse_utc_instant(&known.last_read().unwrap().at).unwrap()
            >= culprit_model::parse_utc_instant(&asked_once.at).unwrap()
    );

    let nowhere = range(contract(), 3).range_id;
    let missing = reader.load(&nowhere).await.unwrap_err();
    assert_eq!(missing.detail, Some(ErrorDetail::Delivery(DeliveryProblem::NotReady)));
    assert_eq!(roots(), 2, "a range without an index costs no root");

    let never_committed = archive.add(9, false);
    let refused = reader.load(&never_committed).await.unwrap_err();
    assert_eq!(refused.diagnostic().and_then(|d| d.locator_in_test()), Some("evidence.commit_index.head_order"));

    let always_newest = TypedRecoveryReader::<TestDomain>::open(archive.clone(), contract()).await.unwrap();
    let before = roots();
    for _ in 0..2 {
        always_newest.load(&first).await.unwrap();
    }
    assert_eq!(roots(), before + 2, "a collector asks for each range in the root of that moment");
}

/// The root of a collector that has as many databases, and as many captures that wait, as it may have.
#[test]
fn finishing_a_diagnosis_retires_only_its_original_and_never_its_publication() {
    let contract = contract();
    let mut pending = Root::new(contract.clone()).unwrap().pending;
    let first = range(contract.clone(), 1);
    let second = range(contract.clone(), 2);
    let first_ref = capture_reference(&first).unwrap();
    let second_ref = capture_reference(&second).unwrap();
    pending.observe(1, &first, true, None).unwrap();
    assert!(pending.diagnostic_input_pending(&contract, &first_ref).unwrap());
    assert!(!pending.diagnostic_input_pending(&contract, &second_ref).unwrap());
    pending.observe(2, &second, true, None).unwrap();
    pending.observe(3, &range(contract.clone(), 3), false, Some(&first_ref)).unwrap();
    assert!(!pending.diagnostic_input_pending(&contract, &first_ref).unwrap());
    assert!(pending.diagnostic_input_pending(&contract, &second_ref).unwrap());
    assert_eq!(pending.unpublished(), 3);
}

#[tokio::test]
async fn the_reader_accepts_the_written_archive_format_and_rejects_an_unknown_one_before_decoding() {
    let root = Root::new(contract()).unwrap();
    let bytes = serde_json::to_vec(&root).unwrap();
    let saved: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(saved["format"], 3);
    let at_root = |bytes| ManifestObject { key: ROOT_KEY.into(), bytes };
    let reopened = super::read_root(&at_root(bytes)).await.unwrap().unwrap();
    reopened.root.validate(&contract()).unwrap();
    let unknown = at_root(br#"{"format":999}"#.to_vec());
    let refusal = super::read_root(&unknown).await.err().unwrap();
    assert_eq!(refusal.detail, DeliveryProblem::UnsupportedSchema.error().detail);
}

#[test]
fn an_archive_at_each_of_its_limits_still_takes_the_next_capture() {
    let mut root = Root::new(contract()).unwrap();
    // The numbers are as long as after a billion commits.
    let newest = range(contract(), 1_000_000_000);
    // A database has one entry, however many incidents it has.
    for database in 0..MAX_DIAGNOSTIC_EPISODES {
        let host = format!("orders-production-{database}.database.example.test");
        let target = DatabaseIdentity::server(EngineId::from_static("fixture"), "orders-production", &host, 1433, None);
        let completion = DiagnosticCompletion {
            controller_version: 1,
            target: CollectionTarget::Database(target),
            parent: &capture_reference(&newest).unwrap(),
        };
        root.diagnostic_heads.observe(&newest, &"1".repeat(64), Some(completion)).unwrap();
    }
    let databases = serde_json::to_vec(&root.diagnostic_heads).unwrap().len();
    // Each range that waits is a row of its own.
    let orders = |most: usize| (1..=most as u64).map(|order| 1_000_000_000 + 2 * order);
    let unpublished = orders(MAX_UNPUBLISHED_ROWS).map(|order| (order, order)).collect::<BTreeMap<_, _>>();
    let undiagnosed =
        orders(MAX_UNDIAGNOSED).map(|order| (order, digest(&order.to_le_bytes()))).collect::<BTreeMap<_, _>>();
    let pending = serde_json::json!({ "unpublished": unpublished, "undiagnosed": undiagnosed });
    root.pending = serde_json::from_value(pending).unwrap();
    let head = CommitIndex {
        store_id: root.store_id.clone(),
        order: 2_000_000_000,
        range_id: newest.range_id.clone(),
        manifest_digest: newest.digest().unwrap(),
        high_sequence: 2_000_000_000,
        previous: Some("3".repeat(64)),
    };
    (root.epoch, root.token) = (1, Some("owner".into()));
    (root.indexed_order, root.high_sequence, root.head) = (head.order, head.high_sequence, Some(head));
    root.validate(&contract()).unwrap();

    let bytes = serde_json::to_vec(&root).unwrap().len();
    println!("{databases} bytes for {MAX_DIAGNOSTIC_EPISODES} databases, {bytes} with everything that waits");
    assert!(encode(&root, MAX_ROOT_BYTES).is_ok(), "{bytes} bytes");
    let proofs = crate::analytical::evidence::EvidenceReadBudget::default().max_proof_bytes;
    assert!(bytes as u64 > proofs, "{bytes} bytes: a reader can't pay the root from the proofs of its answer");
}
