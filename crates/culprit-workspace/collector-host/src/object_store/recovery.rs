use super::*;
use culprit_collector::delivery::recovery::{ArchiveSilence, is_lost};
use culprit_evidence::delivery::heads::DiagnosticHeadPage;
use culprit_evidence::delivery::object_store::bridge::open_upload;
use culprit_model::error::{FailureClass, IoFailure};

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
    async fn diagnostic_original_groups(
        &self,
        keys: &[String],
    ) -> Result<culprit_evidence::delivery::originals::OriginalHistoryLookup> {
        use culprit_evidence::delivery::originals::{OriginalHistoryLookup, validate_original_group_keys};
        validate_original_group_keys(keys)?;
        let (root, _) = self.root().await?;
        let (mut entries, mut lost) = (std::collections::BTreeMap::new(), std::collections::BTreeSet::new());
        for (key, hash) in root.original_groups.selected(keys)? {
            let Some(hash) = hash else {
                entries.insert(key, None);
                continue;
            };
            match self.original_pointer(&hash).await {
                Ok(pointer) => {
                    entries.insert(key, Some(pointer));
                }
                Err(error) if is_lost(&error) => {
                    lost.insert(key);
                }
                Err(error) => return Err(error),
            }
        }
        OriginalHistoryLookup::new(keys, entries, lost)
    }
    async fn pending_ranges(&self, cursor: Option<&str>, limit: u32, order: RecoveryOrder) -> Result<PendingPage> {
        let (root, _) = self.root().await?;
        let committed = root.head.as_ref().map_or(0, |head| head.order);
        let (range_ids, next_cursor) = root.pending.page(cursor, limit, self.reader.id(), committed, order)?;
        Ok(PendingPage { range_ids, next_cursor })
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
        root.pending.diagnostic_input_pending(input)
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
        self.update_root(|root| {
            root.require_owner(fence)?;
            let index = root
                .committed(&receipt.range_id, saved.clone())?
                .ok_or_else(|| locate_error!(integrity(), "delivery.object_store.retire.index_exists"))?;
            if index.manifest_digest != receipt.manifest_digest {
                return Err(locate_error!(integrity(), "delivery.object_store.retire.manifest_matches"));
            }
            root.pending.retire(&receipt.range_id);
            Ok(())
        })
        .await
    }
    async fn recover(&self, cursor: Option<&str>, limit: u32) -> Result<RecoveryPage<P::Domain>> {
        if limit == 0 || limit > MAX_RECOVERY_PAGE {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        let (root, _) = self.root().await?;
        let Some(head) = &root.head else {
            if cursor.is_some() {
                return Err(locate_error!(integrity()));
            }
            return Ok(RecoveryPage { ranges: vec![], next_cursor: None, high_sequence: 0 });
        };
        let mut cursor = match cursor {
            Some(value) if value.len() <= MAX_INDEX_BYTES => {
                serde_json::from_str::<RecoveryCursor>(value).map_err(|_| locate_error!(integrity()))?
            }
            Some(_) => return Err(locate_error!(DeliveryProblem::Capacity.error())),
            None => RecoveryCursor {
                store_id: self.reader.id().to_owned(),
                after: 0,
                head: head.clone(),
                high_sequence: root.high_sequence,
            },
        };
        cursor.validate(&root)?;
        let boundary = self
            .index(&cursor.head.order_key(), &root)
            .await?
            .or_else(|| root.head.as_ref().filter(|head| head.order == cursor.head.order).cloned())
            .ok_or_else(|| locate_error!(integrity()))?;
        if boundary != cursor.head {
            return Err(locate_error!(integrity()));
        }
        let mut ranges = Vec::new();
        let mut bytes = 0usize;
        while cursor.after < cursor.head.order && ranges.len() < limit as usize {
            let order = cursor.after + 1;
            let index = self
                .index(&format!("commits/{order:020}.json"), &root)
                .await?
                .or_else(|| (order == cursor.head.order).then(|| cursor.head.clone()))
                .ok_or_else(|| locate_error!(integrity()))?;
            if index.order != order || (order == cursor.head.order && index != cursor.head) {
                return Err(locate_error!(integrity()));
            }
            let manifest = self.manifest(&index).await?;
            let length = encode(&manifest, MAX_MANIFEST_BYTES)?.len();
            if !ranges.is_empty() && bytes + length > MAX_MANIFEST_BYTES {
                break;
            }
            bytes += length;
            ranges.push(manifest);
            cursor.after = order;
        }
        let next_cursor = if cursor.after < cursor.head.order {
            Some(String::from_utf8(encode(&cursor, MAX_INDEX_BYTES)?).map_err(|_| locate_error!(integrity()))?)
        } else {
            None
        };
        Ok(RecoveryPage { ranges, next_cursor, high_sequence: cursor.high_sequence })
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
            // An object is never replaced, so a damaged file must not take the key of the payload it should have been.
            check_payload(tokio::fs::File::from_std(file), batch).await?;
            // The commit reads every payload back before it names one, so an upload doesn't.
            self.transport.put_file(&batch.object, path, batch.bytes).await?;
        }
        Ok(StagedBatch {
            store_id: self.reader.id().to_owned(),
            object: batch.object.clone(),
            sha256: batch.sha256.clone(),
            bytes: batch.bytes,
        })
    }
    async fn commit(
        &self,
        fence: &Fence,
        expected_head: Option<&str>,
        manifest: &RangeManifest<P::Domain>,
        staged: &[StagedBatch],
    ) -> Result<CommitReceipt> {
        manifest.validate()?;
        if manifest.contract != *self.reader.contract() {
            return Err(locate_error!(
                DeliveryProblem::DestinationChanged.error(),
                "delivery.object_store.commit.contract_matches"
            ));
        }
        let manifest_digest = manifest.digest()?;
        // A root CAS may have succeeded although its HTTP acknowledgement was lost.
        if self.may_have(&manifest.range_id).await? {
            return self.earlier_commit(fence, manifest, &manifest_digest).await;
        }
        self.verify_staged(manifest, staged).await?;
        self.immutable(&manifest_key(&manifest_digest), encode(manifest, MAX_MANIFEST_BYTES)?).await?;
        self.repair_indexes().await?;
        let originals = P::validate_staged(self, manifest).await?;
        for pointer in &originals {
            let bytes = pointer.bytes()?;
            self.immutable(&format!("diagnostic-originals/{}.json", digest(&bytes)), bytes).await?;
        }

        self.indexed.store(false, Ordering::SeqCst);
        let append = |root: &mut Root| {
            root.require_owner(fence)?;
            require_head(root, expected_head)?;
            for pointer in &originals {
                root.original_groups.observe(pointer)?;
            }
            append::<P>(root, manifest, &manifest_digest)
        };
        let index = self.update_root(append).await?;
        // The root already authorizes recovery even if an index write is interrupted.
        self.write_indexes(&index, Some(manifest)).await?;
        Ok(self.receipt(&index))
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
    async fn original_pointer(&self, hash: &str) -> Result<OriginalHistoryPointer> {
        use culprit_evidence::delivery::originals::MAX_POINTER_BYTES;
        let object = self
            .transport
            .get(&format!("diagnostic-originals/{hash}.json"))
            .await?
            .ok_or_else(|| locate_error!(integrity(), "delivery.object_store.original_pointer.missing"))?;
        OriginalHistoryPointer::from_bytes(&read_bytes(object, MAX_POINTER_BYTES).await?, hash)
    }

    async fn earlier_commit(
        &self,
        fence: &Fence,
        manifest: &RangeManifest<P::Domain>,
        manifest_digest: &str,
    ) -> Result<CommitReceipt> {
        // No write follows that would prove the kept root.
        self.kept_root.lock().await.take();
        let (root, _) = self.root().await?;
        root.require_owner(fence)?;
        let existing = self
            .committed_index(&manifest.range_id, &root)
            .await?
            .ok_or_else(|| locate_error!(DeliveryProblem::Conflict.error()))?;
        if existing.manifest_digest != manifest_digest {
            return Err(locate_error!(integrity(), "delivery.object_store.commit.existing_manifest_matches"));
        }
        self.manifest(&existing).await?;
        Ok(self.receipt(&existing))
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
