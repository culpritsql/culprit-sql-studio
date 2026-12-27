use super::{Arc, EvidenceReadBudget, MetadataAccounting, ObjectReadTransport, ReadFence, Result, TransportAllowance};
use culprit_evidence::analytical::evidence::RecoveryPayloadBudget;
use culprit_evidence::delivery::object_store::{
    read_bytes,
    state::{MAX_ROOT_BYTES, ROOT_KEY},
    transport::ObjectRead,
};
use std::sync::atomic::{AtomicUsize, Ordering};
fn fence() -> ReadFence {
    ReadFence {
        cancellation: tokio_util::sync::CancellationToken::new(),
        deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(1),
    }
}
struct Objects {
    gets: AtomicUsize,
}
#[async_trait::async_trait]
impl ObjectReadTransport for Objects {
    async fn get(&self, key: &str) -> Result<Option<ObjectRead>> {
        self.gets.fetch_add(1, Ordering::SeqCst);
        Ok((!key.ends_with("missing.json")).then(|| ObjectRead {
            etag: "stable".into(),
            bytes: 3,
            body: Box::pin(std::io::Cursor::new(vec![1, 2, 3])),
        }))
    }
}
/// What a collector may write, a reader has to be able to read.
#[tokio::test]
async fn the_largest_root_leaves_an_answer_all_its_proofs() {
    struct Largest;
    #[async_trait::async_trait]
    impl ObjectReadTransport for Largest {
        async fn get(&self, _: &str) -> Result<Option<ObjectRead>> {
            let bytes = MAX_ROOT_BYTES as u64;
            Ok(Some(ObjectRead { etag: "stable".into(), bytes, body: Box::pin(std::io::Cursor::new(vec![])) }))
        }
    }
    let budget = EvidenceReadBudget::default();
    assert!(budget.max_proof_bytes < MAX_ROOT_BYTES as u64);
    let accounting = MetadataAccounting::new(Arc::new(Largest), budget, TransportAllowance::payloads(budget), fence());
    assert!(accounting.get(ROOT_KEY).await.unwrap().is_some());
    let work = accounting.work().unwrap();
    assert_eq!((work.reads, work.bytes), (1, 0), "it counts as a read, but not as a proof");
    assert!(accounting.get("manifests/large.json").await.is_err(), "nothing else may be so large");
}
#[tokio::test]
async fn missing_metadata_reads_are_bounded_and_payload_bytes_do_not_consume_the_proof_allowance_twice() {
    let transport = Arc::new(Objects { gets: AtomicUsize::new(0) });
    let budget = EvidenceReadBudget {
        max_queries: 1,
        max_proof_bytes: 3,
        recovery_payloads: Some(RecoveryPayloadBudget::default()),
        ..Default::default()
    };
    let accounting = MetadataAccounting::new(transport.clone(), budget, TransportAllowance::payloads(budget), fence());
    let payload = accounting.get("payloads/owned.ndjson").await.unwrap().unwrap();
    assert_eq!(read_bytes(payload, 3).await.unwrap(), vec![1, 2, 3]);
    assert_eq!(accounting.work().unwrap().reads, 0);
    assert_eq!(accounting.work().unwrap().bytes, 0);
    let object = accounting.get("ranges/exact.json").await.unwrap().unwrap();
    assert_eq!(read_bytes(object, 3).await.unwrap(), vec![1, 2, 3]);
    for _ in 0..3 {
        assert!(accounting.get("missing.json").await.unwrap().is_none());
    }
    assert!(accounting.get("missing.json").await.is_err());
    assert_eq!(transport.gets.load(Ordering::SeqCst), 5);
    assert_eq!(accounting.work().unwrap().bytes, 3);
}
#[tokio::test]
async fn metadata_body_length_is_admitted_before_the_existing_decoder_allocates_or_authenticates_it() {
    let transport = Arc::new(Objects { gets: AtomicUsize::new(0) });
    let budget = EvidenceReadBudget { max_proof_bytes: 2, ..Default::default() };
    let accounting = MetadataAccounting::new(transport.clone(), budget, TransportAllowance::payloads(budget), fence());
    assert!(accounting.get("manifests/exact.json").await.is_err());
    assert_eq!(transport.gets.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn physical_parts_share_one_opt_in_across_ranges_without_using_proof_bytes() {
    let objects = Arc::new(Objects { gets: AtomicUsize::new(0) });
    let mut budget = EvidenceReadBudget { max_proof_bytes: 3, ..Default::default() };
    let disabled = MetadataAccounting::new(objects.clone(), budget, TransportAllowance::payloads(budget), fence());
    let keys = ["plan-batches/db/a.json", "plan-pages/db/b.json", "plan-bodies/db/c.zlib", "payloads/d.ndjson"];
    for key in keys {
        assert!(disabled.get(key).await.is_err());
    }
    assert_eq!(objects.gets.load(Ordering::SeqCst), 0);

    budget.recovery_payloads = Some(RecoveryPayloadBudget { max_objects: 2, max_bytes: 12 });
    let allowance = TransportAllowance::payloads(budget);
    let first = MetadataAccounting::new(objects.clone(), budget, allowance.clone(), fence());
    for key in &keys[..3] {
        assert!(first.get(key).await.unwrap().is_some());
    }
    assert_eq!(first.work().unwrap().bytes, 0);
    assert!(first.get("manifests/a.json").await.unwrap().is_some());
    let second = MetadataAccounting::new(objects.clone(), budget, allowance, fence());
    assert!(second.get(keys[3]).await.unwrap().is_some());
    assert!(second.get(keys[2]).await.is_err());
    assert_eq!(objects.gets.load(Ordering::SeqCst), 5, "a repeated pack cannot refill the answer");
}

#[tokio::test]
async fn plan_downloads_bound_missing_requests_and_refuse_excess_bytes_before_reading_the_body() {
    let objects = Arc::new(Objects { gets: AtomicUsize::new(0) });
    let budget = EvidenceReadBudget {
        max_queries: 1,
        recovery_payloads: Some(RecoveryPayloadBudget { max_objects: 1, max_bytes: 2 }),
        ..Default::default()
    };
    let reader = MetadataAccounting::new(objects.clone(), budget, TransportAllowance::payloads(budget), fence());
    for _ in 0..4 {
        assert!(reader.get("plan-pages/db/missing.json").await.unwrap().is_none());
    }
    assert!(reader.get("plan-bodies/db/large.zlib").await.is_err());
    assert!(reader.get("plan-pages/db/missing.json").await.is_err());
    assert_eq!(objects.gets.load(Ordering::SeqCst), 5);
}
