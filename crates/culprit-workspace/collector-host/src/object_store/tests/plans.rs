use super::*;
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use std::fs;

struct Archive {
    root: tempfile::TempDir,
    files: Arc<FileObjects>,
    contract: Contract,
}

impl Archive {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let contract = prepared(root.path(), 1).manifest().contract.clone();
        let files = FileObjects::at(&root.path().join("archive"));
        Self { root, files, contract }
    }

    async fn create(&self) -> Store {
        Store::create(self.files.clone(), self.contract.clone()).await.unwrap()
    }
    async fn restart(&self) -> Store {
        Store::open(self.files.clone(), self.contract.clone()).await.unwrap()
    }

    async fn stage(&self, store: &Store, scope: &str, data: &[u8]) -> Result<PayloadObject> {
        let path = self.root.path().join("plans.ndjson");
        fs::write(&path, data).unwrap();
        let hash = digest(data);
        let object = PayloadObject {
            object: PayloadObject::batch_key(TelemetryStream::PlanDefinitions, scope, &hash),
            sha256: hash,
            bytes: data.len() as u64,
        };
        stage_payload(store, &object, &path).await?;
        Ok(object)
    }

    fn folder(&self, kind: &str, batch: &PayloadObject) -> std::path::PathBuf {
        self.root.path().join("archive").join(kind).join(batch.plan_scope().unwrap())
    }

    fn packs(&self, batch: &PayloadObject) -> Vec<std::path::PathBuf> {
        fs::read_dir(self.folder("plan-bodies", batch)).unwrap().map(|f| f.unwrap().path()).collect()
    }
}

fn available(text: &str) -> DefinitionPayload {
    DefinitionPayload::from_redacted_text(text.into())
}

fn row(interval: usize, id: usize, plan: DefinitionPayload) -> Vec<u8> {
    let line = serde_json::json!({
        "batch_id": format!("hour-{interval}"),
        "record": {"stream":"plan-definitions","data":{"id":id,"query_definition_id":"query","plan":plan}}
    });
    format!("{line}\n").into_bytes()
}

async fn reopen_bytes(store: &Store, batch: &PayloadObject) -> Vec<u8> {
    let mut reader = store.open_object(batch).await.unwrap();
    let mut result = Vec::new();
    reader.read_to_end(&mut result).await.unwrap();
    result
}

#[tokio::test]
async fn the_same_plan_in_two_hours_is_written_once_and_both_hours_reopen_byte_for_byte() {
    let archive = Archive::new();
    let store = archive.create().await;
    let text = "<plan name=\"δ/表\">\n\\select\t@value</plan>";
    let original = row(1, 1, available(text));
    let first = archive.stage(&store, "database", &original).await.unwrap();
    store.verify_payload(&first).await.unwrap();
    let packs = archive.packs(&first);
    assert_eq!(packs.len(), 1);
    drop(store);
    let store = archive.restart().await;
    let later = row(2, 1, available(text));
    let second = archive.stage(&store, "database", &later).await.unwrap();
    assert_ne!(first.object, second.object);
    assert_eq!(archive.packs(&second), packs);
    let changed = row(3, 1, available("<different/>"));
    let third = archive.stage(&store, "database", &changed).await.unwrap();
    assert_eq!(archive.packs(&third).len(), 2);
    // Loss of the writer index, the original source files and the first interval must not strand the other two.
    fs::remove_dir_all(archive.folder("plan-directory", &first)).unwrap();
    fs::remove_file(archive.root.path().join("plans.ndjson")).unwrap();
    let reopened = archive.restart().await;
    assert_eq!(reopen_bytes(&reopened, &first).await, original);
    fs::remove_file(archive.root.path().join("archive").join(&first.object)).unwrap();
    assert_eq!(reopen_bytes(&reopened, &second).await, later);
    assert_eq!(reopen_bytes(&reopened, &third).await, changed);
}

#[tokio::test]
async fn an_interval_of_plans_needs_one_pack_read_and_cannot_share_it_across_databases() {
    let archive = Archive::new();
    let store = archive.create().await;
    let data: Vec<_> = (0..512).flat_map(|id| row(1, id, available(&format!("<plan id='{id}'/>")))).collect();
    let first = archive.stage(&store, "one", &data).await.unwrap();
    let second = archive.stage(&store, "another", &data).await.unwrap();
    assert_ne!(first.plan_scope(), second.plan_scope());
    assert_eq!(archive.packs(&first).len(), 1);
    assert_eq!(archive.packs(&second).len(), 1);
    archive.files.take_reads();
    assert_eq!(reopen_bytes(&store, &first).await, data);
    let reads = archive.files.take_reads();
    assert_eq!(reads.iter().filter(|(k, _)| k.starts_with("plan-bodies/")).map(|(_, n)| n).sum::<usize>(), 1);
    assert!(reads.iter().all(|(k, _)| !k.starts_with("plan-directory/")));
    let path = &archive.packs(&first)[0];
    let mut bytes = fs::read(path).unwrap();
    bytes[0] ^= 1;
    fs::write(path, bytes).unwrap();
    assert_eq!(problem(store.verify_payload(&first).await), DeliveryProblem::Integrity);
    fs::remove_file(path).unwrap();
    assert_eq!(problem(store.verify_payload(&first).await), DeliveryProblem::Integrity);
    store.verify_payload(&second).await.unwrap();
}

#[tokio::test]
async fn unavailable_and_truncated_bodies_stay_in_their_original_rows() {
    let archive = Archive::new();
    let store = archive.create().await;
    let data = [
        row(3, 1, DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted }),
        row(3, 2, available("truncated").with_cut(true)),
    ]
    .concat();
    let batch = archive.stage(&store, "source", &data).await.unwrap();
    assert!(!archive.folder("plan-bodies", &batch).exists());
    assert!(!archive.folder("plan-directory", &batch).exists());
    assert_eq!(reopen_bytes(&store, &batch).await, data);
}

#[tokio::test]
async fn malformed_bodies_never_enter_a_dictionary_or_publish_a_batch() {
    let archive = Archive::new();
    let store = archive.create().await;
    let mut forged = available("full");
    if let DefinitionPayload::Available { text, .. } = &mut forged {
        *text = "other".into();
    }
    for bad in [row(3, 2, forged), b"{}\n".to_vec(), b"broken".to_vec(), vec![255, b'\n']] {
        assert_eq!(problem(archive.stage(&store, "source", &bad).await), DeliveryProblem::Integrity);
    }
    for kind in ["plan-bodies", "plan-directory", "plan-batches"] {
        assert!(!archive.root.path().join("archive").join(kind).exists());
    }
}

struct Interrupted {
    files: Arc<FileObjects>,
    after: &'static str,
    once: AtomicBool,
}

#[async_trait]
impl ObjectReadTransport for Interrupted {
    async fn get(&self, key: &str) -> Result<Option<ObjectRead>> {
        self.files.get(key).await
    }
}

#[async_trait]
impl ObjectTransport for Interrupted {
    async fn put(&self, key: &str, bytes: Vec<u8>, condition: WriteCondition<'_>) -> Result<ObjectWrite> {
        let result = self.files.put(key, bytes, condition).await?;
        if key.starts_with(self.after) && self.once.swap(false, Ordering::SeqCst) {
            return Err(transport_error());
        }
        Ok(result)
    }

    async fn put_file(&self, key: &str, path: &Path, bytes: u64) -> Result<ObjectWrite> {
        self.files.put_file(key, path, bytes).await
    }
}

#[tokio::test]
async fn lost_acknowledgement_at_each_write_boundary_resumes_without_a_second_body() {
    let source = row(1, 1, available("<saved/>"));
    for after in ["plan-bodies/", "plan-directory/", "plan-pages/", "plan-batches/"] {
        let archive = Archive::new();
        let interrupted = Interrupted { files: archive.files.clone(), after, once: AtomicBool::new(true) };
        let store = Store::create(Arc::new(interrupted), archive.contract.clone()).await.unwrap();
        assert_eq!(problem(archive.stage(&store, "database", &source).await), DeliveryProblem::Transport, "{after}");
        drop(store);
        let reopened = archive.restart().await;
        assert!(reopened.checkpoint_head().await.unwrap().is_none());
        let batch = archive.stage(&reopened, "database", &source).await.unwrap();
        reopened.verify_payload(&batch).await.unwrap();
        assert_eq!(archive.packs(&batch).len(), 1, "{after}");
        assert_eq!(reopen_bytes(&reopened, &batch).await, source);
    }
}

fn distinct_bodies(archive: &Archive, batch: &PayloadObject) -> usize {
    fs::read_dir(archive.folder("plan-directory", batch))
        .unwrap()
        .map(|file| {
            let bytes = fs::read(file.unwrap().path()).unwrap();
            serde_json::from_slice::<BTreeMap<String, serde_json::Value>>(&bytes).unwrap().len()
        })
        .sum()
}

#[tokio::test]
async fn a_full_directory_bucket_preserves_earlier_locations_and_finds_new_bodies_after_restart() {
    let archive = Archive::new();
    let store = archive.create().await;
    let data: Vec<_> = (0..4097).flat_map(|id| row(1, id, available(&format!("<plan id='{id}'/>")))).collect();
    let first = archive.stage(&store, "database", &data).await.unwrap();
    let packs = archive.packs(&first);
    assert_eq!(distinct_bodies(&archive, &first), 4097);
    drop(store);
    let reopened = archive.restart().await;
    let later: Vec<_> = (0..4097).rev().flat_map(|id| row(2, id, available(&format!("<plan id='{id}'/>")))).collect();
    let batch = archive.stage(&reopened, "database", &later).await.unwrap();
    assert_eq!(archive.packs(&batch).len(), packs.len());
    assert_eq!(reopen_bytes(&reopened, &batch).await, later);
    assert_eq!(reopen_bytes(&reopened, &first).await, data);
}

#[tokio::test]
#[ignore = "archive volume and recovery exercise"]
async fn replay_many_closed_intervals_without_repeating_plan_bodies() {
    const VERSIONS: usize = 1808;
    const APPEARANCES: usize = 38118;
    let archive = Archive::new();
    let mut store = archive.create().await;
    let element = "<RelOp NodeId='1' PhysicalOp='Hash Match'/>".repeat(48);
    let versions: Vec<_> = (0..VERSIONS).map(|id| available(&format!("<plan id='{id}'>{element}</plan>"))).collect();
    let mut logical_bytes = 0;
    let mut intervals = Vec::new();
    for start in (0..APPEARANCES).step_by(VERSIONS) {
        let data: Vec<_> = versions
            .iter()
            .take(APPEARANCES - start)
            .enumerate()
            .flat_map(|(id, plan)| row(start, id, plan.clone()))
            .collect();
        let object = archive.stage(&store, "database", &data).await.unwrap();
        logical_bytes += data.len() as u64;
        intervals.push(object);
        drop(store);
        store = archive.restart().await;
    }
    let first = &intervals[0];
    assert_eq!(distinct_bodies(&archive, first), VERSIONS);
    let mut physical_bytes = 0;
    for kind in ["plan-batches", "plan-pages", "plan-bodies", "plan-directory"] {
        for entry in fs::read_dir(archive.folder(kind, first)).unwrap() {
            physical_bytes += entry.unwrap().metadata().unwrap().len();
        }
    }
    eprintln!(
        "{} intervals, {APPEARANCES} rows, {VERSIONS} bodies, {logical_bytes} input bytes, {physical_bytes} archive bytes",
        intervals.len()
    );
    assert!(physical_bytes < logical_bytes / 2);
    fs::remove_dir_all(archive.folder("plan-directory", first)).unwrap();
    for batch in &intervals {
        store.verify_payload(batch).await.unwrap();
    }
}
