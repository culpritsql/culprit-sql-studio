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
        Store::create(FixturePolicy, self.files.clone(), self.contract.clone()).await.unwrap()
    }
    async fn restart(&self) -> Store {
        Store::open(FixturePolicy, self.files.clone(), self.contract.clone()).await.unwrap()
    }

    async fn stage(&self, store: &Store, scope: &str, data: &[u8]) -> Result<PayloadObject> {
        let path = self.root.path().join(format!("{}.ndjson", digest(data)));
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
    fs::remove_file(archive.root.path().join(format!("{}.ndjson", first.sha256))).unwrap();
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

enum Interrupt {
    AfterPut(&'static str),
    Reading(&'static str),
}

struct Interrupted {
    files: Arc<FileObjects>,
    when: Interrupt,
    once: AtomicBool,
}

#[async_trait]
impl ObjectReadTransport for Interrupted {
    async fn get(&self, key: &str) -> Result<Option<ObjectRead>> {
        if matches!(self.when, Interrupt::Reading(prefix) if key.starts_with(prefix))
            && self.once.swap(false, Ordering::SeqCst)
        {
            return Err(transport_error());
        }
        self.files.get(key).await
    }
}

#[async_trait]
impl ObjectTransport for Interrupted {
    async fn put(&self, key: &str, bytes: Vec<u8>, condition: WriteCondition<'_>) -> Result<ObjectWrite> {
        let result = self.files.put(key, bytes, condition).await?;
        if matches!(self.when, Interrupt::AfterPut(prefix) if key.starts_with(prefix))
            && self.once.swap(false, Ordering::SeqCst)
        {
            return Err(transport_error());
        }
        Ok(result)
    }

    async fn put_file(&self, key: &str, upload: FileUpload) -> Result<ObjectWrite> {
        self.files.put_file(key, upload).await
    }
}

#[tokio::test]
async fn an_unreachable_pack_waits_for_a_retry_without_publishing_a_replacement() {
    let archive = Archive::new();
    let interrupted = Interrupted {
        files: archive.files.clone(),
        when: Interrupt::Reading("plan-bodies/"),
        once: AtomicBool::new(true),
    };
    let store = Store::create(FixturePolicy, Arc::new(interrupted), archive.contract.clone()).await.unwrap();
    let shared = available("<same/>");
    let first = archive.stage(&store, "database", &row(1, 1, shared.clone())).await.unwrap();
    let original = archive.packs(&first);
    let next = row(2, 1, shared);
    assert_eq!(problem(archive.stage(&store, "database", &next).await), DeliveryProblem::Transport);
    assert_eq!(fs::read_dir(archive.folder("plan-batches", &first)).unwrap().count(), 1);
    let repeated = archive.stage(&store, "database", &next).await.unwrap();
    assert_eq!(reopen_bytes(&store, &repeated).await, next);
    assert_eq!(archive.packs(&repeated), original);
}

#[tokio::test]
async fn an_unreachable_directory_never_authorizes_a_rebuild() {
    let archive = Archive::new();
    let first = archive.stage(&archive.create().await, "database", &row(1, 1, available("<saved/>"))).await.unwrap();
    let path = archive.folder("plan-directory", &first).join("bucket.json");
    let before = fs::read(&path).unwrap();
    let interrupted = Interrupted {
        files: archive.files.clone(),
        when: Interrupt::Reading("plan-directory/"),
        once: AtomicBool::new(true),
    };
    let store = Store::open(FixturePolicy, Arc::new(interrupted), archive.contract.clone()).await.unwrap();
    let next = row(2, 1, available("<new/>"));
    assert_eq!(problem(archive.stage(&store, "database", &next).await), DeliveryProblem::Transport);
    assert_eq!(fs::read(path).unwrap(), before);
    assert_eq!(archive.packs(&first).len(), 1);
    let second = archive.stage(&store, "database", &next).await.unwrap();
    assert_eq!(reopen_bytes(&store, &second).await, next);
}

#[tokio::test]
async fn a_damaged_directory_is_rebuilt_from_fresh_plans_without_touching_committed_intervals() {
    for invalid_json in [true, false] {
        let archive = Archive::new();
        let original = row(1, 1, available("<earlier/>"));
        let first = archive.stage(&archive.create().await, "database", &original).await.unwrap();
        let path = archive.folder("plan-directory", &first).join("bucket.json");
        if invalid_json {
            fs::write(&path, b"{").unwrap();
        } else {
            let mut hints: BTreeMap<String, serde_json::Value> =
                serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            hints.values_mut().next().unwrap()["length"] = 0.into();
            fs::write(&path, serde_json::to_vec(&hints).unwrap()).unwrap();
        }
        let store = archive.restart().await;
        let new = row(2, 1, available("<new/>"));
        let next = archive.stage(&store, "database", &new).await.unwrap();
        let rebuilt: BTreeMap<String, serde_json::Value> = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(rebuilt.len(), 1);
        assert!(rebuilt.values().next().unwrap()["length"].as_u64().unwrap() > 0);
        let reopened = archive.restart().await;
        let later = row(3, 1, available("<new/>"));
        let last = archive.stage(&reopened, "database", &later).await.unwrap();
        assert_eq!(archive.packs(&first).len(), 2);
        for (batch, bytes) in [(&first, original), (&next, new), (&last, later)] {
            assert_eq!(reopen_bytes(&reopened, batch).await, bytes);
        }
    }
}

#[tokio::test]
async fn a_valid_pack_with_the_wrong_location_cannot_lend_a_different_statement_to_an_interval() {
    let archive = Archive::new();
    let store = archive.create().await;
    let a = available("<first/>");
    let b = available("<other/>");
    let original = [row(1, 1, a.clone()), row(1, 2, b.clone())].concat();
    let first = archive.stage(&store, "database", &original).await.unwrap();
    let path = archive.folder("plan-directory", &first).join("bucket.json");
    let mut hints: BTreeMap<String, serde_json::Value> = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let mut values = hints.values_mut();
    std::mem::swap(values.next().unwrap(), values.next().unwrap());
    fs::write(&path, serde_json::to_vec(&hints).unwrap()).unwrap();
    let next = [row(2, 1, a), row(2, 2, b)].concat();
    let second = archive.stage(&store, "database", &next).await.unwrap();
    assert_eq!(reopen_bytes(&store, &second).await, next);
    assert_eq!(reopen_bytes(&store, &first).await, original);
    assert_eq!(archive.packs(&first).len(), 2);
}

#[tokio::test]
async fn lost_acknowledgement_at_each_write_boundary_resumes_without_a_second_body() {
    let source = row(1, 1, available("<saved/>"));
    for after in ["plan-bodies/", "plan-directory/", "plan-pages/", "plan-batches/"] {
        let archive = Archive::new();
        let interrupted =
            Interrupted { files: archive.files.clone(), when: Interrupt::AfterPut(after), once: AtomicBool::new(true) };
        let store = Store::create(FixturePolicy, Arc::new(interrupted), archive.contract.clone()).await.unwrap();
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

#[tokio::test]
async fn a_damaged_pack_cannot_contaminate_the_next_observation_or_change_an_old_one() {
    for missing in [false, true] {
        let archive = Archive::new();
        let store = archive.create().await;
        let observed = |hour| row(hour, 1, available("<later/>"));
        let first = archive.stage(&store, "database", &observed(1)).await.unwrap();
        let damaged = archive.packs(&first).pop().unwrap();
        if missing {
            fs::remove_file(&damaged).unwrap();
        } else {
            fs::write(&damaged, b"damaged").unwrap();
        }
        assert_eq!(problem(store.verify_payload(&first).await), DeliveryProblem::Integrity);
        let fresh = archive.stage(&store, "database", &observed(2)).await.unwrap();
        store.verify_payload(&fresh).await.unwrap();
        let before = archive.packs(&fresh);
        drop(store);
        let reopened = archive.restart().await;
        let later = archive.stage(&reopened, "database", &observed(3)).await.unwrap();
        assert_eq!(archive.packs(&later).len(), before.len());
        assert_eq!(distinct_bodies(&archive, &later), 1);
        assert_eq!(reopen_bytes(&reopened, &fresh).await, observed(2));
        assert_eq!(reopen_bytes(&reopened, &later).await, observed(3));
        assert_eq!(problem(reopened.verify_payload(&first).await), DeliveryProblem::Integrity);
        if missing {
            assert!(!damaged.exists());
        } else {
            assert_eq!(fs::read(&damaged).unwrap(), b"damaged");
        }
    }
}

struct HeldDirectory {
    files: Arc<FileObjects>,
    hold: AtomicBool,
    read: tokio::sync::Notify,
    resume: tokio::sync::Notify,
}

#[async_trait]
impl ObjectReadTransport for HeldDirectory {
    async fn get(&self, key: &str) -> Result<Option<ObjectRead>> {
        let snapshot = self.files.get(key).await?;
        if key.starts_with("plan-directory/") && self.hold.swap(false, Ordering::SeqCst) {
            self.read.notify_one();
            self.resume.notified().await;
        }
        Ok(snapshot)
    }
}
#[async_trait]
impl ObjectTransport for HeldDirectory {
    async fn put(&self, key: &str, bytes: Vec<u8>, condition: WriteCondition<'_>) -> Result<ObjectWrite> {
        self.files.put(key, bytes, condition).await
    }
    async fn put_file(&self, key: &str, upload: FileUpload) -> Result<ObjectWrite> {
        self.files.put_file(key, upload).await
    }
}

#[tokio::test]
async fn queued_intervals_share_one_body_while_another_database_progresses() {
    let archive = Archive::new();
    let transport = Arc::new(HeldDirectory {
        files: archive.files.clone(),
        hold: AtomicBool::new(true),
        read: Default::default(),
        resume: Default::default(),
    });
    let store = Store::create(FixturePolicy, transport.clone(), archive.contract.clone()).await.unwrap();
    let a = [row(1, 1, available("<same/>")), row(1, 2, available("<first/>"))].concat();
    let b = [row(2, 1, available("<same/>")), row(2, 3, available("<second/>"))].concat();
    let other = row(3, 1, available("<same/>"));
    let first = archive.stage(&store, "database", &a);
    let remaining = async {
        transport.read.notified().await;
        let another = async {
            let third = archive.stage(&store, "another", &other).await.unwrap();
            assert_eq!(reopen_bytes(&store, &third).await, other);
            transport.resume.notify_one();
        };
        let (second, ()) = tokio::join!(biased;archive.stage(&store,"database",&b),another);
        second.unwrap()
    };
    let (a_batch, b_batch) =
        tokio::time::timeout(std::time::Duration::from_secs(5), async { tokio::join!(first, remaining) })
            .await
            .unwrap();
    let a_batch = a_batch.unwrap();
    assert_eq!(archive.packs(&a_batch).len(), 2);
    assert_eq!(distinct_bodies(&archive, &a_batch), 3);
    assert_eq!(reopen_bytes(&store, &a_batch).await, a);
    assert_eq!(reopen_bytes(&store, &b_batch).await, b);
}
