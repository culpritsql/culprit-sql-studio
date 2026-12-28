use super::files::FileObjects;
use super::*;
use culprit_collector::delivery::{evidence::PreparedRange, recovery::stage_and_commit};
use culprit_evidence::analytical::{
    catalog::PhysicalCatalog,
    test_support::{FixtureDomain, FixtureRecovery, JsonProjection},
};
use culprit_evidence::delivery::{object_store::read_json, recovery::PendingPage};
use culprit_model::ErrorDetail;
use culprit_protocol::{
    DiagnosticEvidenceRef, NativeRecordIdentity, REPRESENTATION_VERSION, TelemetryStream, batch_id,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

/// Each range has so many incidents of its own.
struct FixturePolicy<const INCIDENTS: usize>;
#[async_trait]
impl<const INCIDENTS: usize> RecoveryPolicy for FixturePolicy<INCIDENTS> {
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
        &self,
        _: &dyn RecoveryStore<FixtureDomain>,
        manifest: &RangeManifest<FixtureDomain>,
    ) -> Result<Vec<OriginalHistoryPointer>> {
        Ok((0..INCIDENTS).map(|number| incident(manifest, number)).collect())
    }
}
type Store = ObjectRecoveryStore<FixturePolicy<0>>;
type IncidentStore = ObjectRecoveryStore<FixturePolicy<1>>;

/// Every second range has its first incident in the same list, and the others of a range are in the lists after it.
fn incident(manifest: &RangeManifest<FixtureDomain>, number: usize) -> OriginalHistoryPointer {
    let sequence = manifest.capture.revision.as_ref().unwrap().sequence.parse::<u32>().unwrap();
    let (stream, source_scope_id) = (TelemetryStream::OperationalSamples, digest(b"scope"));
    let batch_id = batch_id(&manifest.capture.observation_id, stream).unwrap();
    OriginalHistoryPointer {
        group_key: format!(
            "{:02x}{}",
            (sequence as usize % 2 + number) % 256,
            &digest(format!("{} {number}", manifest.range_id).as_bytes())[2..]
        ),
        range_id: manifest.range_id.clone(),
        manifest_digest: manifest.digest().unwrap(),
        reference: DiagnosticEvidenceRef {
            origin: Default::default(),
            capture: manifest.capture.clone(),
            manifest_sha256: manifest.capture_manifest_sha256.clone().into(),
            source_scope_id,
            stream,
            native_key: NativeRecordIdentity::Operational { source: "deadlocks".into(), key: "one".into() },
            batch_id,
            record_id: digest(b"row").into(),
            payload_sha256: digest(b"payload").into(),
            representation_version: REPRESENTATION_VERSION,
            row_ordinal: number as u32,
        },
    }
}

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

async fn listed(store: &Store) -> Vec<String> {
    let page = store.pending_ranges(None, 128, RecoveryOrder::OldestFirst).await.unwrap();
    assert_eq!((page.lost, page.next_cursor), (vec![], None));
    page.range_ids
}

#[tokio::test]
async fn a_restart_reads_the_committed_range_back_and_fences_the_replaced_owner() {
    let root = tempfile::tempdir().unwrap();
    let files = root.path().join("recovery");
    let [first, second] = [1, 2].map(|sequence| prepared(root.path(), sequence));
    let contract = first.manifest().contract.clone();
    let store = Store::create(FixturePolicy, FileObjects::at(&files), contract.clone()).await.unwrap();
    assert_eq!(
        problem(Store::create(FixturePolicy, FileObjects::at(&files), contract.clone()).await),
        DeliveryProblem::Conflict,
        "a second creation must not replace the history"
    );
    let replaced = store.acquire().await.unwrap();
    stage_and_commit(&store, &replaced, None, &first).await.unwrap();
    drop(store);

    let store = Store::open(FixturePolicy, FileObjects::at(&files), contract).await.unwrap();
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
    assert_eq!(store.committed_ranges().await.unwrap(), [first.manifest().clone(), second.manifest().clone()]);
}

#[tokio::test]
async fn a_damaged_file_does_not_block_the_payload_it_should_have_been() {
    let root = tempfile::tempdir().unwrap();
    let range = prepared(root.path(), 1);
    let objects = FileObjects::at(&root.path().join("recovery"));
    let store = Store::create(FixturePolicy, objects, range.manifest().contract.clone()).await.unwrap();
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
async fn a_commit_reads_its_own_payload_once_and_nothing_of_the_commit_before_it() {
    let root = tempfile::tempdir().unwrap();
    let [first, second] = [1, 2].map(|sequence| prepared(root.path(), sequence));
    let objects = FileObjects::at(&root.path().join("recovery"));
    let store = Store::create(FixturePolicy, objects.clone(), first.manifest().contract.clone()).await.unwrap();
    let owner = store.acquire().await.unwrap();
    stage_and_commit(&store, &owner, None, &first).await.unwrap();
    objects.take_reads();
    stage_and_commit(&store, &owner, Some(&first.manifest().range_id), &second).await.unwrap();
    let mut expected = vec![
        (second.manifest().batches[0].object.clone(), 1),
        (format!("ranges/{}.json", second.manifest().range_id), 1),
    ];
    expected.sort();
    assert_eq!(objects.take_reads(), expected);
}

#[tokio::test]
async fn the_first_commit_after_a_crash_writes_the_indexes_that_the_crash_left_out() {
    let root = tempfile::tempdir().unwrap();
    let files = root.path().join("recovery");
    let [first, second] = [1, 2].map(|sequence| prepared(root.path(), sequence));
    let contract = first.manifest().contract.clone();
    let head = &first.manifest().range_id;
    let store = Store::create(FixturePolicy, FileObjects::at(&files), contract.clone()).await.unwrap();
    stage_and_commit(&store, &store.acquire().await.unwrap(), None, &first).await.unwrap();
    drop(store);
    // The root names a commit before its indexes are written, so a crash in between leaves this.
    let indexes = [format!("ranges/{head}.json"), "commits/00000000000000000001.json".into()];
    let saved = || indexes.each_ref().map(|key| std::fs::read(files.join(key)).ok());
    let written = saved();
    assert!(written.iter().all(Option::is_some));
    for key in &indexes {
        std::fs::remove_file(files.join(key)).unwrap();
    }

    let store = Store::open(FixturePolicy, FileObjects::at(&files), contract).await.unwrap();
    assert_eq!(listed(&store).await, std::slice::from_ref(head), "the root names it");
    stage_and_commit(&store, &store.acquire().await.unwrap(), Some(head), &second).await.unwrap();
    assert_eq!(saved(), written);
    assert_eq!(listed(&store).await, [head.clone(), second.manifest().range_id.clone()]);
}

#[tokio::test]
async fn a_range_is_listed_from_the_moment_that_the_root_names_it_and_only_once() {
    let root = tempfile::tempdir().unwrap();
    let files = root.path().join("recovery");
    let range = prepared(root.path(), 1);
    let (contract, batch) = (range.manifest().contract.clone(), &range.manifest().batches[0]);
    let store = Store::create(FixturePolicy, FileObjects::at(&files), contract.clone()).await.unwrap();
    store.acquire().await.unwrap();
    // The process dies when the archive has everything but the new root.
    let staged = store.stage(&batch.into(), &range.batch_path(batch)).await.unwrap();
    store.prepare(range.manifest(), &[staged]).await.unwrap();
    drop(store);

    let store = Store::open(FixturePolicy, FileObjects::at(&files), contract).await.unwrap();
    assert_eq!(listed(&store).await, Vec::<String>::new(), "the queue still has it");
    let owner = store.acquire().await.unwrap();
    for _again in 0..2 {
        stage_and_commit(&store, &owner, None, &range).await.unwrap();
        assert_eq!(listed(&store).await, [range.manifest().range_id.clone()]);
    }
}

#[tokio::test]
async fn with_little_memory_the_list_is_only_slower_and_a_lost_index_is_named_and_hides_no_other() {
    let root = tempfile::tempdir().unwrap();
    let files = root.path().join("recovery");
    let ranges = [1, 2, 3, 4, 5, 6].map(|sequence| prepared(root.path(), sequence));
    let ids = ranges.each_ref().map(|range| range.manifest().range_id.clone());
    let objects = FileObjects::at(&files);
    let mut store = Store::create(FixturePolicy, objects.clone(), ranges[0].manifest().contract.clone()).await.unwrap();
    store.numbers.room = 2;
    let owner = store.acquire().await.unwrap();
    for (at, range) in ranges.iter().enumerate() {
        stage_and_commit(&store, &owner, at.checked_sub(1).map(|before| ids[before].as_str()), range).await.unwrap();
    }
    let key = |order: usize| format!("commits/{order:020}.json");
    objects.take_reads();
    assert_eq!(listed(&store).await, ids);
    let read = [key(3), key(4), key(5), ROOT_KEY.into()].map(|key| (key, 1));
    assert_eq!(objects.take_reads(), read, "it knows two, and the root names the newest");

    // A read that fails says nothing about the range, so the whole page has to come again.
    std::fs::remove_file(files.join(key(3))).unwrap();
    std::fs::create_dir(files.join(key(3))).unwrap();
    let failed = store.pending_ranges(None, 128, RecoveryOrder::OldestFirst).await;
    assert_eq!(problem(failed), DeliveryProblem::Transport);
    std::fs::remove_dir(files.join(key(3))).unwrap();
    std::fs::copy(files.join(key(5)), files.join(key(4))).unwrap();
    let page = store.pending_ranges(None, 5, RecoveryOrder::NewestFirst).await.unwrap();
    let next = page.next_cursor.clone();
    let found = [5, 4, 1].map(|at| ids[at].clone()).to_vec();
    assert_eq!(page, PendingPage { range_ids: found, lost: vec![key(4), key(3)], next_cursor: next.clone() });
    let page = store.pending_ranges(next.as_deref(), 5, RecoveryOrder::NewestFirst).await.unwrap();
    assert_eq!(page.range_ids, [ids[0].clone()]);
}

#[tokio::test]
async fn an_archive_in_another_format_is_refused_by_name_and_left_as_it_is() {
    let root = tempfile::tempdir().unwrap();
    let files = root.path().join("recovery");
    let contract = prepared(root.path(), 1).manifest().contract.clone();
    drop(Store::create(FixturePolicy, FileObjects::at(&files), contract.clone()).await.unwrap());
    let mut old: serde_json::Value = serde_json::from_slice(&std::fs::read(files.join(ROOT_KEY)).unwrap()).unwrap();
    // The first format had no number.
    old.as_object_mut().unwrap().remove("format").unwrap();
    std::fs::write(files.join(ROOT_KEY), old.to_string()).unwrap();
    let refused = Store::open(FixturePolicy, FileObjects::at(&files), contract).await.err().unwrap();
    assert!(refused.message.contains("another version of the collector"), "{refused:?}");
    assert_eq!(problem::<()>(Err(refused)), DeliveryProblem::UnsupportedSchema);
    assert_eq!(std::fs::read(files.join(ROOT_KEY)).unwrap(), old.to_string().as_bytes());
}

#[tokio::test]
async fn the_next_range_does_not_wait_for_a_lost_manifest_whose_indexes_a_crash_left_out() {
    let root = tempfile::tempdir().unwrap();
    let files = root.path().join("recovery");
    let [first, second] = [1, 2].map(|sequence| prepared(root.path(), sequence));
    let contract = first.manifest().contract.clone();
    let head = &first.manifest().range_id;
    let store = Store::create(FixturePolicy, FileObjects::at(&files), contract.clone()).await.unwrap();
    stage_and_commit(&store, &store.acquire().await.unwrap(), None, &first).await.unwrap();
    drop(store);
    std::fs::remove_file(files.join(manifest_key(&first.manifest().digest().unwrap()))).unwrap();
    std::fs::remove_file(files.join(format!("ranges/{head}.json"))).unwrap();

    let store = Store::open(FixturePolicy, FileObjects::at(&files), contract).await.unwrap();
    stage_and_commit(&store, &store.acquire().await.unwrap(), Some(head), &second).await.unwrap();
    assert_eq!(store.load(&second.manifest().range_id).await.unwrap(), *second.manifest());
}

/// An archive that has committed this many ranges, none of which the warehouse has.
async fn after_an_outage(objects: &Arc<FileObjects>, contract: &Contract, commits: u64) -> (Store, CommitIndex) {
    drop(Store::create(FixturePolicy, objects.clone(), contract.clone()).await.unwrap());
    let (mut root, etag) = read_json::<Root>(&**objects, ROOT_KEY, MAX_ROOT_BYTES).await.unwrap().unwrap();
    for order in 1..=commits {
        root.pending.insert(order).unwrap();
    }
    let [range_id, manifest_digest, previous] = [commits, 0, commits - 1].map(|made_up| digest(&made_up.to_le_bytes()));
    let head = CommitIndex {
        store_id: root.store_id.clone(),
        order: commits,
        range_id,
        manifest_digest,
        high_sequence: commits,
        previous: Some(previous),
    };
    (root.epoch, root.token) = (1, Some("before".into()));
    (root.head, root.indexed_order, root.high_sequence) = (Some(head.clone()), commits, commits);
    let bytes = encode(&root, MAX_ROOT_BYTES).unwrap();
    objects.put(ROOT_KEY, bytes, WriteCondition::Matches(&etag)).await.unwrap();
    (Store::open(FixturePolicy, objects.clone(), contract.clone()).await.unwrap(), head)
}

#[tokio::test]
async fn an_archive_takes_the_next_capture_however_many_the_warehouse_does_not_have() {
    let root = tempfile::tempdir().unwrap();
    let next = prepared(root.path(), 1);
    let objects = FileObjects::at(&root.path().join("recovery"));
    let (store, head) = after_an_outage(&objects, &next.manifest().contract, 20_000).await;
    let owner = store.acquire().await.unwrap();
    stage_and_commit(&store, &owner, Some(&head.range_id), &next).await.unwrap();
    let newest = store.pending_ranges(None, 1, RecoveryOrder::NewestFirst).await.unwrap();
    assert_eq!(newest.range_ids, [next.manifest().range_id.clone()]);
}

#[tokio::test]
async fn an_incident_is_known_from_the_moment_that_the_root_names_its_list_and_later_ones_dont_replace_it() {
    let root = tempfile::tempdir().unwrap();
    let files = root.path().join("recovery");
    let ranges = [1, 2, 3].map(|sequence| prepared(root.path(), sequence));
    let incidents = ranges.each_ref().map(|range| incident(range.manifest(), 0));
    let keys = incidents.each_ref().map(|incident| incident.group_key.clone());
    let contract = ranges[0].manifest().contract.clone();
    let store = IncidentStore::create(FixturePolicy, FileObjects::at(&files), contract.clone()).await.unwrap();
    // The process dies when the archive has the new list, but not the root that names it.
    store.acquire().await.unwrap();
    store.lists_with(&incidents[..1]).await.unwrap();
    drop(store);

    let mut head = None;
    for (at, range) in ranges.iter().enumerate() {
        let store = IncidentStore::open(FixturePolicy, FileObjects::at(&files), contract.clone()).await.unwrap();
        let owner = store.acquire().await.unwrap();
        let known = async || store.diagnostic_original_groups(&keys).await.unwrap().entries().clone();
        let expected = |count: usize| {
            let known = |place: usize| (place < count).then(|| incidents[place].clone());
            keys.iter().enumerate().map(|(place, key)| (key.clone(), known(place))).collect::<BTreeMap<_, _>>()
        };
        assert_eq!(known().await, expected(at));
        stage_and_commit(&store, &owner, head, range).await.unwrap();
        assert_eq!(known().await, expected(at + 1));
        head = Some(&range.manifest().range_id);
        let written = std::fs::metadata(files.join(ROOT_KEY)).unwrap().len();
        assert_eq!(store.root_bytes(), written, "the metric shows what each commit writes");
    }
}

/// An archive that takes 20 ms for each answer, as one in another region does. It counts what it is asked for, and
/// refuses every incident while it is `closed`.
struct Distant {
    files: Arc<FileObjects>,
    reads: AtomicU64,
    closed: AtomicBool,
}
impl Distant {
    const ANSWERS_AFTER: Duration = Duration::from_millis(20);
}
#[async_trait]
impl ObjectReadTransport for Distant {
    async fn get(&self, key: &str) -> Result<Option<ObjectRead>> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(Self::ANSWERS_AFTER).await;
        if self.closed.load(Ordering::SeqCst) && key.starts_with("diagnostic-originals/") {
            return Err(transport_error());
        }
        self.files.get(key).await
    }
}
#[async_trait]
impl ObjectTransport for Distant {
    async fn put(&self, key: &str, bytes: Vec<u8>, condition: WriteCondition<'_>) -> Result<ObjectWrite> {
        tokio::time::sleep(Self::ANSWERS_AFTER).await;
        self.files.put(key, bytes, condition).await
    }
    async fn put_file(&self, key: &str, upload: FileUpload) -> Result<ObjectWrite> {
        tokio::time::sleep(Self::ANSWERS_AFTER).await;
        self.files.put_file(key, upload).await
    }
}

/// A diagnosis gives all the earlier evidence that it needs 30 seconds. One request after the other would take 82.
#[tokio::test(start_paused = true)]
async fn a_sample_with_as_many_incidents_as_may_be_is_kept_and_found_in_time_in_a_distant_archive() {
    let root = tempfile::tempdir().unwrap();
    let range = prepared(root.path(), 1);
    let keys = (0..MAX_ORIGINAL_HISTORY_LOOKUP_GROUPS).map(|number| incident(range.manifest(), number).group_key);
    let keys = keys.collect::<Vec<_>>();
    let archive = Arc::new(Distant {
        files: FileObjects::at(&root.path().join("recovery")),
        reads: AtomicU64::new(0),
        closed: AtomicBool::new(false),
    });
    let contract = range.manifest().contract.clone();
    type Store = ObjectRecoveryStore<FixturePolicy<MAX_ORIGINAL_HISTORY_LOOKUP_GROUPS>>;
    let store = Store::create(FixturePolicy, archive.clone(), contract).await.unwrap();
    let owner = store.acquire().await.unwrap();
    for (what, limit) in [("commit", 15), ("lookup", 15)] {
        let started = tokio::time::Instant::now();
        match what {
            "commit" => drop(stage_and_commit(&store, &owner, None, &range).await.unwrap()),
            _ => {
                let lookup = store.diagnostic_original_groups(&keys).await.unwrap();
                assert!(lookup.lost().is_empty() && lookup.entries().values().all(Option::is_some));
            }
        }
        assert!(started.elapsed() < Duration::from_secs(limit), "the {what} took {:?}", started.elapsed());
    }
    // An archive that doesn't answer is asked for a few of them, not for each.
    archive.closed.store(true, Ordering::SeqCst);
    let before = archive.reads.load(Ordering::SeqCst);
    let error = store.diagnostic_original_groups(&keys).await.err().unwrap();
    assert_eq!(error.detail, transport_error().detail);
    assert!(archive.reads.load(Ordering::SeqCst) - before < 300, "the root, 256 lists and one group of incidents");
}

#[tokio::test]
async fn a_lost_list_never_looks_like_new_incidents_and_stops_only_the_commits_that_need_it() {
    let root = tempfile::tempdir().unwrap();
    let files = root.path().join("recovery");
    let ranges = [1, 2, 3, 4].map(|sequence| prepared(root.path(), sequence));
    let ids = ranges.each_ref().map(|range| range.manifest().range_id.clone());
    let keys = ranges.each_ref().map(|range| incident(range.manifest(), 0).group_key);
    let contract = ranges[0].manifest().contract.clone();
    let store = IncidentStore::create(FixturePolicy, FileObjects::at(&files), contract).await.unwrap();
    let owner = store.acquire().await.unwrap();
    stage_and_commit(&store, &owner, None, &ranges[0]).await.unwrap();
    stage_and_commit(&store, &owner, Some(&ids[0]), &ranges[1]).await.unwrap();
    let list = store.root().await.unwrap().0.original_groups.of(&keys[..1]).unwrap().remove(0).saved.unwrap();
    let path = files.join(original_groups_key(&list));
    let saved = std::fs::read(&path).unwrap();
    for damage in [None, Some(&b"{}"[..])] {
        match damage {
            None => std::fs::remove_file(&path).unwrap(),
            Some(bytes) => std::fs::write(&path, bytes).unwrap(),
        }
        let lookup = store.diagnostic_original_groups(&keys).await.unwrap();
        assert_eq!(*lookup.lost(), BTreeSet::from([keys[0].clone(), keys[2].clone()]), "seen or not, nobody knows");
        assert!(lookup.entries()[&keys[1]].is_some() && lookup.entries()[&keys[3]].is_none());
        let refused = stage_and_commit(&store, &owner, Some(&ids[1]), &ranges[2]).await;
        assert_eq!(problem(refused), DeliveryProblem::Integrity);
    }
    stage_and_commit(&store, &owner, Some(&ids[1]), &ranges[3]).await.unwrap();
    std::fs::write(&path, saved).unwrap();
    stage_and_commit(&store, &owner, Some(&ids[3]), &ranges[2]).await.unwrap();
    assert!(store.diagnostic_original_groups(&keys).await.unwrap().entries().values().all(Option::is_some));
}

#[tokio::test]
async fn file_objects_keep_the_conditions_that_the_protocol_relies_on() {
    let root = tempfile::tempdir().unwrap();
    let objects = FileObjects::at(root.path());
    let written = |write: ObjectWrite| matches!(write, ObjectWrite::Written(_));
    let put = |bytes: &[u8], condition| objects.put("payloads/one", bytes.to_vec(), condition);
    assert!(!written(put(b"first", WriteCondition::Matches("none")).await.unwrap()));
    assert!(written(put(b"first", WriteCondition::Absent).await.unwrap()));
    assert!(!written(put(b"second", WriteCondition::Absent).await.unwrap()));
    let etag = objects.get("payloads/one").await.unwrap().unwrap().etag;
    assert!(written(put(b"second", WriteCondition::Matches(&etag)).await.unwrap()));
    assert!(!written(put(b"third", WriteCondition::Matches(&etag)).await.unwrap()));
    assert_eq!(std::fs::read(root.path().join("payloads/one")).unwrap(), b"second");
    for outside in ["../outside", "/outside", "payloads/../../outside"] {
        assert_eq!(problem(objects.put(outside, vec![], WriteCondition::Absent).await), DeliveryProblem::Integrity);
        assert_eq!(problem(objects.get(outside).await), DeliveryProblem::Integrity);
    }
}

#[test]
fn file_upload_rejects_bad_metadata_and_checks_the_file_again_before_sending() {
    let source = tempfile::NamedTempFile::new().unwrap();
    let upload = |bytes, sha: &str| FileUpload::new(source.reopen().unwrap(), bytes, sha);
    assert_eq!(problem(upload(0, "not-a-digest")), DeliveryProblem::Integrity);
    assert_eq!(problem(upload(MAX_RANGE_BYTES + 1, &digest(b""))), DeliveryProblem::Capacity);
    let pinned = upload(0, &digest(b"")).unwrap();
    std::fs::write(source.path(), b"changed").unwrap();
    assert_eq!(problem(pinned.into_reader()), DeliveryProblem::Integrity);
}

#[tokio::test]
async fn stage_streams_the_verified_handle_and_sha256_through_watched_without_reopening_the_path() {
    struct VerifiedOnly {
        source: std::path::PathBuf,
        files: Arc<FileObjects>,
        recorded: std::sync::Mutex<Vec<(String, u64, String)>>,
    }
    #[async_trait]
    impl ObjectReadTransport for VerifiedOnly {
        async fn get(&self, key: &str) -> Result<Option<ObjectRead>> {
            self.files.get(key).await
        }
    }
    #[async_trait]
    impl ObjectTransport for VerifiedOnly {
        async fn put(&self, key: &str, bytes: Vec<u8>, condition: WriteCondition<'_>) -> Result<ObjectWrite> {
            self.files.put(key, bytes, condition).await
        }
        async fn put_file(&self, key: &str, upload: FileUpload) -> Result<ObjectWrite> {
            std::fs::remove_file(&self.source).unwrap();
            self.recorded.lock().unwrap().push((key.to_owned(), upload.bytes(), upload.sha256().to_owned()));
            self.files.put_file(key, upload).await
        }
    }

    let root = tempfile::tempdir().unwrap();
    let range = prepared(root.path(), 1);
    let spy = Arc::new(VerifiedOnly {
        source: range.batch_path(&range.manifest().batches[0]),
        files: FileObjects::at(&root.path().join("recovery")),
        recorded: std::sync::Mutex::new(Vec::new()),
    });
    let store = Store::create(FixturePolicy, spy.clone(), range.manifest().contract.clone()).await.unwrap();
    let owner = store.acquire().await.unwrap();
    stage_and_commit(&store, &owner, None, &range).await.unwrap();

    let batch = &range.manifest().batches[0];
    assert_eq!(*spy.recorded.lock().unwrap(), vec![(batch.object.clone(), batch.bytes, batch.sha256.clone())],);
    let mut stored = Vec::new();
    store.open_object(&batch.into()).await.unwrap().read_to_end(&mut stored).await.unwrap();
    assert_eq!(digest(&stored), batch.sha256);
}

mod plans;
