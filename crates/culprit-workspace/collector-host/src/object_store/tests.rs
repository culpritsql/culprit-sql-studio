use super::files::FileObjects;
use super::*;
use culprit_collector::delivery::{evidence::PreparedRange, recovery::stage_and_commit};
use culprit_evidence::analytical::{
    catalog::PhysicalCatalog,
    test_support::{FixtureDomain, FixtureRecovery, JsonProjection},
};
use culprit_model::ErrorDetail;

struct FixturePolicy;
#[async_trait]
impl RecoveryPolicy for FixturePolicy {
    type Domain = FixtureDomain;
    fn eligible(_: &RangeManifest<FixtureDomain>) -> Result<bool> {
        Ok(true)
    }
    fn settled_parent(_: &RangeManifest<FixtureDomain>) -> Option<&DiagnosticCaptureRef> {
        None
    }
    fn completion(_: &RangeManifest<FixtureDomain>) -> Option<DiagnosticCompletion<'_>> {
        None
    }
    fn validate_pending_input(_: &RangeManifest<FixtureDomain>, _: &DiagnosticCaptureRef, _: u32) -> Result<()> {
        Err(integrity())
    }
    async fn validate_staged(
        _: &dyn RecoveryStore<FixtureDomain>,
        _: &RangeManifest<FixtureDomain>,
    ) -> Result<Vec<OriginalHistoryPointer>> {
        Ok(vec![])
    }
}
type Store = ObjectRecoveryStore<FixturePolicy>;

fn prepared(directory: &Path, sequence: u32) -> PreparedRange<FixtureDomain> {
    let catalog = PhysicalCatalog::<JsonProjection>::new().unwrap();
    let recovery = FixtureRecovery::with_sequence("file:warehouse", &catalog, sequence).unwrap();
    let directory = directory.join(sequence.to_string());
    let prepared = PreparedRange::for_fixture(recovery.manifest, directory.clone());
    std::fs::create_dir(&directory).unwrap();
    let mut row = serde_json::to_vec(&recovery.row).unwrap();
    row.push(b'\n');
    std::fs::write(prepared.batch_path(&prepared.manifest().batches[0]), row).unwrap();
    prepared
}
fn problem<T>(result: Result<T>) -> DeliveryProblem {
    match result.err().unwrap().detail {
        Some(ErrorDetail::Delivery(problem)) => problem,
        other => panic!("expected a delivery problem, not {other:?}"),
    }
}

#[tokio::test]
async fn a_restart_reads_the_committed_range_back_and_fences_the_replaced_owner() {
    let root = tempfile::tempdir().unwrap();
    let files = root.path().join("recovery");
    let [first, second] = [1, 2].map(|sequence| prepared(root.path(), sequence));
    let contract = first.manifest().contract.clone();
    let store = Store::create(FileObjects::at(&files), contract.clone()).await.unwrap();
    assert_eq!(
        problem(Store::create(FileObjects::at(&files), contract.clone()).await),
        DeliveryProblem::Conflict,
        "a second creation must not replace the history"
    );
    let replaced = store.acquire().await.unwrap();
    stage_and_commit(&store, &replaced, None, &first).await.unwrap();
    drop(store);

    let store = Store::open(FileObjects::at(&files), contract).await.unwrap();
    let head = first.manifest().range_id.clone();
    assert_eq!(store.load(&head).await.unwrap(), *first.manifest());
    let mut payload = Vec::new();
    let batch = &first.manifest().batches[0];
    store.open_object(&batch.into()).await.unwrap().read_to_end(&mut payload).await.unwrap();
    assert_eq!(digest(&payload), batch.sha256);

    let owner = store.acquire().await.unwrap();
    let late = stage_and_commit(&store, &replaced, Some(&head), &second).await;
    assert_eq!(problem(late), DeliveryProblem::Fenced);
    let detached = stage_and_commit(&store, &owner, None, &second).await;
    assert_eq!(problem(detached), DeliveryProblem::Conflict);
    stage_and_commit(&store, &owner, Some(&head), &second).await.unwrap();
    assert_eq!(store.recover(None, 8).await.unwrap().ranges, [first.manifest().clone(), second.manifest().clone()]);
}

#[tokio::test]
async fn a_damaged_file_does_not_block_the_payload_it_should_have_been() {
    let root = tempfile::tempdir().unwrap();
    let range = prepared(root.path(), 1);
    let objects = FileObjects::at(&root.path().join("recovery"));
    let store = Store::create(objects, range.manifest().contract.clone()).await.unwrap();
    let owner = store.acquire().await.unwrap();
    let path = range.batch_path(&range.manifest().batches[0]);
    let payload = std::fs::read(&path).unwrap();
    let mut damaged = payload.clone();
    damaged[0] ^= 1;
    std::fs::write(&path, damaged).unwrap();
    assert_eq!(problem(stage_and_commit(&store, &owner, None, &range).await), DeliveryProblem::Integrity);
    std::fs::write(&path, payload).unwrap();
    stage_and_commit(&store, &owner, None, &range).await.unwrap();
}

#[tokio::test]
async fn file_objects_keep_the_conditions_that_the_protocol_relies_on() {
    let root = tempfile::tempdir().unwrap();
    let objects = FileObjects::at(root.path());
    let written = |write: ObjectWrite| matches!(write, ObjectWrite::Written);
    let put = |bytes: &[u8], condition| objects.put("payloads/one", bytes.to_vec(), condition);
    assert!(!written(put(b"first", WriteCondition::Matches("none")).await.unwrap()));
    assert!(written(put(b"first", WriteCondition::Absent).await.unwrap()));
    assert!(!written(put(b"second", WriteCondition::Absent).await.unwrap()));
    let etag = objects.get("payloads/one").await.unwrap().unwrap().etag;
    assert!(written(put(b"second", WriteCondition::Matches(&etag)).await.unwrap()));
    assert!(!written(put(b"third", WriteCondition::Matches(&etag)).await.unwrap()));
    assert_eq!(std::fs::read(root.path().join("payloads/one")).unwrap(), b"second");
    let source = root.path().join("payloads/one");
    assert_eq!(problem(objects.put_file("payloads/two", &source, 5).await), DeliveryProblem::Integrity);
    for outside in ["../outside", "/outside", "payloads/../../outside"] {
        assert_eq!(problem(objects.put(outside, vec![], WriteCondition::Absent).await), DeliveryProblem::Integrity);
        assert_eq!(problem(objects.get(outside).await), DeliveryProblem::Integrity);
    }
}
