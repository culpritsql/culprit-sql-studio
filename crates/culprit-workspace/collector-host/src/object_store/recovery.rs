use super::*;
use culprit_collector::delivery::recovery::{ArchiveSilence, is_lost};
use culprit_evidence::delivery::heads::DiagnosticHeadPage;
use culprit_evidence::delivery::object_store::bridge::open_upload;
use culprit_model::error::{FailureClass, IoFailure};
use std::collections::{BTreeMap, BTreeSet};

/// As many requests as a transport sends side by side, so other work gets its turn between two groups.
const READ_TOGETHER: usize = 8;

#[async_trait]
impl<P: RecoveryPolicy> RecoveryStore<P::Domain> for ObjectRecoveryStore<P> {
    fn silence(&self) -> Option<ArchiveSilence> {
        self.transport.silence()
    }
    async fn checkpoint_head(&self) -> Result<Option<String>> {
        Ok(self.root().await?.0.head_id().map(str::to_owned))
    }
    async fn captured_range(
        &self,
        range: &culprit_protocol::CapturedRange,
    ) -> Result<Option<culprit_model::CaptureIdentity>> {
        let Some(range_key) = coverage_key(range)? else {
            return Ok(None);
        };
        let key = format!("coverage/{range_key}.json");
        let (root, _) = self.root().await?;
        if let Some(index) = self.index(&key, &root).await? {
            return self.capture_for_index(&index, range, &root).await.map(Some);
        }
        if let Some(head) = &root.head {
            let manifest = self.manifest(head).await?;
            if coverage_key(&P::Domain::captured_range(&manifest.source)?)?.as_deref() == Some(range_key.as_str()) {
                return Ok(Some(manifest.capture));
            }
        }
        Ok(None)
    }

    async fn diagnostic_heads(&self, cursor: Option<&str>, limit: u32) -> Result<DiagnosticHeadPage> {
        let (root, _) = self.root().await?;
        root.diagnostic_heads.page(cursor, limit, root.high_sequence)
    }
    async fn diagnostic_original_groups(&self, keys: &[String]) -> Result<OriginalHistoryLookup> {
        validate_original_group_keys(keys)?;
        let (root, _) = self.root().await?;
        let (mut entries, mut lost, mut known) = (BTreeMap::new(), BTreeSet::new(), vec![]);
        for (selected, list) in self.group_lists(root.original_groups.of(keys)?).await? {
            let list = match list {
                Err(_) => {
                    // Whether the archive has seen these groups is no longer known.
                    lost.extend(selected.keys);
                    continue;
                }
                Ok(list) => list,
            };
            for key in selected.keys {
                match list.pointer(&key) {
                    Some(hash) => known.push((key, hash.to_owned())),
                    None => {
                        entries.insert(key, None);
                    }
                }
            }
        }
        // One sample can have thousands of them, and all its evidence has to be there within half a minute.
        let (known, hashes): (Vec<_>, Vec<String>) = known.into_iter().unzip();
        let read = hashes.into_iter().map(|hash| async move { or_lost(self.original_pointer(&hash).await) });
        for (key, pointer) in known.into_iter().zip(side_by_side(read).await?) {
            match pointer {
                Err(_) => {
                    lost.insert(key);
                }
                Ok(pointer) => {
                    entries.insert(key, Some(pointer));
                }
            }
        }
        OriginalHistoryLookup::new(keys, entries, lost)
    }
    async fn pending_ranges(&self, cursor: Option<&str>, limit: u32, order: RecoveryOrder) -> Result<PendingPage> {
        let (root, _) = &self.root().await?;
        let committed = root.head.as_ref().map_or(0, |head| head.order);
        let (orders, next_cursor) = root.pending.page(cursor, limit, self.reader.id(), committed, order)?;
        let (mut range_ids, mut lost) = (vec![], vec![]);
        let read = orders.iter().copied().map(|order| async move { or_lost(self.range_at(order, root).await) });
        for (order, range_id) in orders.iter().zip(side_by_side(read).await?) {
            match range_id {
                Err(_) => lost.push(order_key(*order)),
                Ok(range_id) => range_ids.push(range_id),
            }
        }
        Ok(PendingPage { range_ids, lost, next_cursor })
    }
    async fn pending_diagnostic_inputs(&self, cursor: Option<&str>, limit: u32) -> Result<RecoveryPage<P::Domain>> {
        let (root, _) = self.root().await?;
        let (ids, next_cursor) = root.pending.diagnostic_page(
            cursor,
            limit,
            self.reader.id(),
            root.head.as_ref().map_or(0, |head| head.order),
        )?;
        let mut ranges = Vec::new();
        for id in ids {
            let committed = self.committed_index(&id, &root).await?.ok_or_else(|| locate_error!(integrity()));
            let manifest = match committed {
                Ok(index) => self.manifest(&index).await,
                Err(error) => Err(error),
            };
            match manifest {
                // Without its manifest nothing says whose sample this was. Its delivery reports the lost range.
                Err(error) if is_lost(&error) => {}
                manifest => ranges.push(manifest?),
            }
        }
        Ok(RecoveryPage { ranges, next_cursor, high_sequence: root.high_sequence })
    }
    async fn diagnostic_input_pending(&self, input: &DiagnosticCaptureRef, controller_version: u32) -> Result<bool> {
        let (root, _) = self.root().await?;
        let index = self
            .committed_index(&range_id_for(self.reader.contract(), &input.capture)?, &root)
            .await?
            .ok_or_else(|| locate_error!(DeliveryProblem::NotReady.error()))?;
        let manifest = self.manifest(&index).await?;
        P::validate_pending_input(&manifest, input, controller_version)?;
        root.pending.diagnostic_input_pending(self.reader.contract(), input)
    }
    async fn retire(
        &self,
        fence: &Fence,
        publication: &culprit_collector::delivery::sink::PublishedRange,
    ) -> Result<()> {
        let receipt = publication.receipt();
        if publication.store_id() != self.reader.id() {
            return Err(locate_error!(
                DeliveryProblem::DestinationChanged.error(),
                "delivery.object_store.retire.store_matches"
            ));
        }
        // Commits wait for the root, but not for this.
        let saved = self.saved_range_index(&receipt.range_id).await?;
        let retire = |root: &mut Root| {
            root.require_owner(fence)?;
            let index = root
                .committed(&receipt.range_id, saved.clone())?
                .ok_or_else(|| locate_error!(integrity(), "delivery.object_store.retire.index_exists"))?;
            if index.manifest_digest != receipt.manifest_digest {
                return Err(locate_error!(integrity(), "delivery.object_store.retire.manifest_matches"));
            }
            root.pending.retire(index.order);
            Ok(index.order)
        };
        self.numbers.forget(self.update_root(retire).await?);
        Ok(())
    }
}
#[async_trait]
impl<P: RecoveryPolicy> RecoveryRead<P::Domain> for ObjectRecoveryStore<P> {
    fn id(&self) -> &str {
        self.reader.id()
    }
    async fn load(&self, id: &str) -> Result<RangeManifest<P::Domain>> {
        self.reader.load(id).await
    }
    async fn capture_manifest(&self, capture: &culprit_model::CaptureIdentity) -> Result<RangeManifest<P::Domain>> {
        self.reader.capture_manifest(capture).await
    }
    async fn open_object(&self, batch: &PayloadObject) -> Result<RecoveryReader> {
        self.reader.open_object(batch).await
    }
}
#[async_trait]
impl<P: RecoveryPolicy> RecoveryWrite<P::Domain> for ObjectRecoveryStore<P> {
    async fn stage(&self, batch: &PayloadObject, path: &Path) -> Result<StagedBatch> {
        validate_payload(batch)?;
        let (source, bytes) = (path.to_owned(), batch.bytes);
        let file = tokio::task::spawn_blocking(move || open_upload(&source, bytes))
            .await
            .map_err(|_| locate_error!(transport_error()))?
            .map_err(missing_is_damaged)?;
        if !batch.is_empty() {
            use tokio::io::AsyncSeekExt;
            // An object is never replaced, so a damaged file must not take the key of the payload it should have been.
            let mut file = tokio::fs::File::from_std(file);
            check_payload(&mut file, batch).await?;
            file.rewind().await.map_err(|_| locate_error!(DeliveryProblem::Storage.error()))?;
            if let Some(scope) = batch.plan_scope() {
                plans::stage(self, batch, scope, file).await?;
            } else {
                // Commit verifies the upload against the original before publication.
                let file = file.into_std().await;
                self.transport.put_verified_file(&batch.object, file, path, batch.bytes, &batch.sha256).await?;
            }
        }
        Ok(StagedBatch {
            store_id: self.reader.id().to_owned(),
            object: batch.object.clone(),
            sha256: batch.sha256.clone(),
            bytes: batch.bytes,
        })
    }
    async fn earlier_commit(
        &self,
        fence: &Fence,
        manifest: &RangeManifest<P::Domain>,
    ) -> Result<Option<CommitReceipt>> {
        if !self.may_have(&manifest.range_id).await? {
            return Ok(None);
        }
        // No write follows that would prove the kept root.
        self.kept_root.lock().await.take();
        let (root, _) = self.root().await?;
        root.require_owner(fence)?;
        let existing = self
            .committed_index(&manifest.range_id, &root)
            .await?
            .ok_or_else(|| locate_error!(DeliveryProblem::Conflict.error()))?;
        if existing.manifest_digest != manifest.digest()? {
            return Err(locate_error!(integrity(), "delivery.object_store.commit.existing_manifest_matches"));
        }
        self.manifest(&existing).await?;
        Ok(Some(self.receipt(&existing)))
    }
    async fn prepare(&self, manifest: &RangeManifest<P::Domain>, staged: &[StagedBatch]) -> Result<()> {
        manifest.validate()?;
        if manifest.contract != *self.reader.contract() {
            return Err(locate_error!(
                DeliveryProblem::DestinationChanged.error(),
                "delivery.object_store.commit.contract_matches"
            ));
        }
        self.verify_staged(manifest, staged).await?;
        self.immutable(&manifest_key(&manifest.digest()?), encode(manifest, MAX_MANIFEST_BYTES)?).await
    }
    async fn commit(
        &self,
        fence: &Fence,
        expected_head: Option<&str>,
        range: &PreparedCommit<P::Domain>,
    ) -> Result<CommitReceipt> {
        let manifest = range.manifest();
        self.repair_indexes().await?;
        // What a diagnosis refers to may have been committed just before it.
        let originals = P::validate_staged_in(self.roster.as_deref(), self, manifest).await?;
        let pointers = originals.iter().map(OriginalHistoryPointer::bytes).collect::<Result<Vec<_>>>()?;
        side_by_side(pointers.into_iter().map(|bytes| async move {
            self.immutable(&format!("diagnostic-originals/{}.json", digest(&bytes)), bytes).await
        }))
        .await?;
        let lists = self.lists_with(&originals).await?;

        self.indexed.store(false, Ordering::SeqCst);
        let append = |root: &mut Root| {
            root.require_owner(fence)?;
            require_head(root, expected_head)?;
            root.original_groups.replace(&lists)?;
            append::<P>(root, manifest, range.digest())
        };
        let index = self.update_root(append).await?;
        self.numbers.keep(index.order, &index.range_id);
        // The root already authorizes recovery even if an index write is interrupted.
        self.write_indexes(&index, Some(manifest)).await?;
        Ok(self.receipt(&index))
    }
}

/// The answers in the order of the requests. Each group of them ends before the next begins, and none begins after an
/// error: an archive that can't be reached would let every one of thousands run into its time limit.
async fn side_by_side<T, F: Future<Output = Result<T>>>(requests: impl IntoIterator<Item = F>) -> Result<Vec<T>> {
    let (mut requests, mut answers) = (requests.into_iter(), vec![]);
    loop {
        let group = requests.by_ref().take(READ_TOGETHER).collect::<Vec<_>>();
        if group.is_empty() {
            return Ok(answers);
        }
        for answer in futures_util::future::join_all(group).await {
            answers.push(answer?);
        }
    }
}

/// A lost object is an answer about that object. Any other error concerns the archive.
fn or_lost<T>(answer: Result<T>) -> Result<Result<T>> {
    match answer {
        Err(error) if !is_lost(&error) => Err(error),
        answer => Ok(answer),
    }
}

/// Nothing writes the file of a finished capture again, so another try can't find it either.
fn missing_is_damaged(error: culprit_model::Error) -> culprit_model::Error {
    match error.diagnostic().and_then(|diagnostic| diagnostic.class) {
        Some(class @ FailureClass::Io { kind: IoFailure::NotFound, .. }) => {
            locate_error!(integrity(), "delivery.object_store.stage.payload_exists").with_class(class)
        }
        _ => error,
    }
}

fn require_head(root: &Root, expected: Option<&str>) -> Result<()> {
    if root.head_id() != expected {
        return Err(locate_error!(DeliveryProblem::Conflict.error()));
    }
    Ok(())
}

fn next_index<D: RangeDomain>(root: &Root, manifest: &RangeManifest<D>, manifest_digest: &str) -> Result<CommitIndex> {
    let sequence = manifest
        .capture
        .revision
        .as_ref()
        .ok_or_else(|| locate_error!(integrity(), "delivery.object_store.commit.revision_exists"))?
        .sequence
        .parse::<u64>()
        .map_err(|_| locate_error!(integrity(), "delivery.object_store.commit.revision_sequence_unsigned"))?;
    let order = root.head.as_ref().map_or(Ok(1), |head| {
        head.order.checked_add(1).ok_or_else(|| locate_error!(integrity(), "delivery.object_store.commit.order_fits"))
    })?;
    Ok(CommitIndex {
        store_id: root.store_id.clone(),
        order,
        range_id: manifest.range_id.clone(),
        manifest_digest: manifest_digest.to_owned(),
        high_sequence: root.high_sequence.max(sequence),
        previous: root.head_id().map(str::to_owned),
    })
}

fn append<P: RecoveryPolicy>(
    root: &mut Root,
    manifest: &RangeManifest<P::Domain>,
    manifest_digest: &str,
) -> Result<CommitIndex> {
    let index = next_index(root, manifest, manifest_digest)?;
    root.diagnostic_heads.observe(manifest, &index.manifest_digest, P::completion(manifest))?;
    for advance in &manifest.advances {
        if root.checkpoints.get(&advance.stream_key) != advance.previous.as_ref() {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        root.checkpoints.insert(advance.stream_key.clone(), advance.next.clone());
    }
    root.pending.observe(index.order, manifest, P::eligible(manifest)?, P::settled_parent(manifest))?;
    root.indexed_order = index.order - 1;
    root.high_sequence = index.high_sequence;
    root.head = Some(index.clone());
    Ok(index)
}

impl<P: RecoveryPolicy> ObjectRecoveryStore<P> {
    async fn range_at(&self, order: u64, root: &Root) -> Result<String> {
        if let Some(known) = self.numbers.range_id(order) {
            return Ok(known);
        }
        let range_id = self.index_at(order, root).await?.range_id;
        self.numbers.keep(order, &range_id);
        Ok(range_id)
    }
    /// Each list with what it holds, or the reason why it is lost.
    async fn group_lists(&self, selected: Vec<SelectedList>) -> Result<Vec<(SelectedList, Result<OriginalGroupList>)>> {
        side_by_side(selected.into_iter().map(|list| async move {
            let saved = or_lost(self.group_list(list.saved.as_deref()).await)?;
            Ok((list, saved))
        }))
        .await
    }
    async fn group_list(&self, saved: Option<&str>) -> Result<OriginalGroupList> {
        let Some(digest) = saved else { return Ok(OriginalGroupList::default()) };
        let object = self
            .transport
            .get(&original_groups_key(digest))
            .await?
            .ok_or_else(|| locate_error!(integrity(), "delivery.object_store.original_groups.missing"))?;
        OriginalGroupList::from_bytes(&read_bytes(object, MAX_LIST_BYTES).await?, digest)
    }
    /// Writes each list that gets one of these groups. The root still names the lists as they were, so nobody misses
    /// the new ones if the commit fails.
    pub(super) async fn lists_with(&self, originals: &[OriginalHistoryPointer]) -> Result<Vec<ChangedList>> {
        if originals.is_empty() {
            return Ok(vec![]);
        }
        let keys = originals.iter().map(|pointer| pointer.group_key.clone()).collect::<Vec<_>>();
        let selected = self.last_known(|root| root.original_groups.of(&keys)).await??;
        side_by_side(self.group_lists(selected).await?.into_iter().map(|(selected, list)| async move {
            let mut list = list?;
            for pointer in originals.iter().filter(|pointer| selected.keys.contains(&pointer.group_key)) {
                list.observe(pointer)?;
            }
            let (changed, bytes) = selected.changed(&list)?;
            self.immutable(&original_groups_key(&changed.after), bytes).await?;
            Ok(changed)
        }))
        .await
    }
    async fn original_pointer(&self, hash: &str) -> Result<OriginalHistoryPointer> {
        let object = self
            .transport
            .get(&format!("diagnostic-originals/{hash}.json"))
            .await?
            .ok_or_else(|| locate_error!(integrity(), "delivery.object_store.original_pointer.missing"))?;
        OriginalHistoryPointer::from_bytes(&read_bytes(object, MAX_POINTER_BYTES).await?, hash)
    }

    fn receipt(&self, index: &CommitIndex) -> CommitReceipt {
        CommitReceipt {
            store_id: self.reader.id().to_owned(),
            manifest_digest: index.manifest_digest.clone(),
            head: index.range_id.clone(),
        }
    }
    async fn verify_staged(&self, manifest: &RangeManifest<P::Domain>, staged: &[StagedBatch]) -> Result<()> {
        let payloads = manifest.payloads().collect::<Vec<_>>();
        if staged.len() != payloads.len() {
            return Err(locate_error!(integrity(), "delivery.object_store.staged.batch_count"));
        }
        for (batch, receipt) in payloads.iter().zip(staged) {
            if receipt.store_id != self.reader.id()
                || receipt.object != batch.object
                || receipt.sha256 != batch.sha256
                || receipt.bytes != batch.bytes
            {
                return Err(locate_error!(integrity(), "delivery.object_store.staged.receipt_matches"));
            }
            self.verify_payload(batch).await?;
        }
        Ok(())
    }
}
