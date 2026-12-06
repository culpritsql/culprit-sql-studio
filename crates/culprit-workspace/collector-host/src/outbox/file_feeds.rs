//! A file reader advances only with its validated original, including during crash recovery.
use super::{Files, Outbox, Reservation, journal, storage};
use crate::failure::journal_failure;
use culprit_core::telemetry::*;
use culprit_model::Result;
use culprit_model::locate_error;
use rusqlite::{Connection, OptionalExtension, Transaction, params};

pub(super) const SCHEMA: &str = "
    CREATE TABLE file_feed_heads(
        feed_id TEXT PRIMARY KEY CHECK(length(feed_id)=64),
        position TEXT CHECK(length(CAST(position AS BLOB))<=1024),
        pending_capture TEXT UNIQUE REFERENCES captures(observation_id),
        CHECK(position IS NOT NULL OR pending_capture IS NOT NULL));";

impl Outbox {
    /// Reconcile the fenced archive checkpoint before the source is activated. A local lead is expected when
    /// accepted originals are waiting for delivery. A restored empty volume resumes at the archived position.
    pub async fn restore_file_feed(
        &mut self,
        feed_id: &str,
        recovery: &(impl culprit_collector::delivery::recovery::StreamCheckpointRead + ?Sized),
    ) -> Result<()> {
        use culprit_evidence::delivery::evidence::StreamAdvance;
        if self.recovery_store_id() != Some(recovery.store_id()) {
            return Err(locate_error!(DeliveryProblem::DestinationChanged.error()));
        }
        let Some(encoded) = recovery.stream_checkpoint(&StreamAdvance::file_feed_key(feed_id)?).await? else {
            return Ok(());
        };
        let archived: FileFeedPosition = journal::decode(&encoded)?;
        if !archived.is_valid() {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
        self.files
            .run(|| {
                let id = feed_id.to_owned();
                move |files| files.restore_file_position(&id, archived)
            })
            .await
    }

    pub async fn file_feed_position(&self, feed_id: &str) -> Result<Option<FileFeedPosition>> {
        if !valid_digest(feed_id) {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        self.files
            .run(|| {
                let feed_id = feed_id.to_owned();
                move |files| position(&files.journal.conn, &feed_id)
            })
            .await
    }
}

fn position(conn: &Connection, feed_id: &str) -> Result<Option<FileFeedPosition>> {
    let encoded: Option<Option<String>> = conn
        .query_row("SELECT position FROM file_feed_heads WHERE feed_id=?1", [feed_id], |row| row.get(0))
        .optional()
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    let position: Option<FileFeedPosition> = encoded.flatten().map(|value| journal::decode(&value)).transpose()?;
    if position.as_ref().is_some_and(|position| !position.is_valid()) {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    }
    Ok(position)
}

impl Files {
    fn restore_file_position(&mut self, id: &str, archived: FileFeedPosition) -> Result<()> {
        let extension_metadata_bytes = self.store.journal.extension_metadata_bytes;
        let max_bytes = self.store.journal.limits.max_bytes;
        let tx = self
            .store
            .journal
            .conn
            .transaction()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if let Some(local) = position(&tx, id)? {
            if local.segment > archived.segment
                || local.segment == archived.segment
                    && local.file_id == archived.file_id
                    && (local.offset > archived.offset && !archived.sealed
                        || local.offset == archived.offset
                            && local.anchor == archived.anchor
                            && (!archived.sealed || local.sealed))
            {
                return Ok(());
            }
            // A divergent, nonempty volume needs reconciliation. Its pending originals still own their offsets.
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        tx.execute(
            "INSERT INTO file_feed_heads(feed_id,position) VALUES(?1,?2)",
            params![id, journal::encode(&archived)?],
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if journal::capture_bytes(&tx)?
            .checked_add(journal::metadata_bytes_with(&tx, extension_metadata_bytes)?)
            .is_none_or(|bytes| bytes > max_bytes)
        {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        tx.commit().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
    }

    pub(super) fn write_file_page(
        &mut self,
        reservation: Reservation,
        source: CollectionDescription,
        records: Vec<TelemetryRecord>,
    ) -> Result<crate::capture::CaptureResult> {
        let written = self.write_reserved_file_page(&reservation, source, &records);
        self.finish(reservation)?;
        written
    }

    fn write_reserved_file_page(
        &mut self,
        reservation: &Reservation,
        source: CollectionDescription,
        records: &[TelemetryRecord],
    ) -> Result<crate::capture::CaptureResult> {
        let capture = &reservation.entry;
        let range =
            source.observation.file_feed_range().ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
        source.matches_request(&capture.request)?;
        if capture.request.collection().streams().len() != 1 {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        let tx = self
            .journal
            .conn
            .transaction()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if position(&tx, &range.feed_id)? != range.previous {
            return Err(locate_error!(CollectionStop::SourceChanged.error()));
        }
        let registered = tx
            .execute(
                "INSERT INTO file_feed_heads(feed_id,pending_capture) VALUES(?1,?2)
             ON CONFLICT(feed_id) DO UPDATE SET pending_capture=excluded.pending_capture WHERE pending_capture IS NULL",
                params![range.feed_id, capture.identity.observation_id],
            )
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if registered != 1 {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        // All file handles were closed by the reader before the page reached this worker.
        if !journal::Journal::settle_file_capture(&tx, &capture.identity.observation_id)? {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        tx.commit().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let mut files = crate::record_verification::create_bound(
            self.capture_admission.clone(),
            &reservation.directory,
            capture.request.clone(),
            capture.identity.clone(),
            None,
            super::saved_binding::for_capture(capture),
        )?;
        files.describe(source)?;
        files.write_stream(0, records)?;
        files.confirm_source(SourceCompletion::Verified)?;
        files.finish_diagnosed(0)
    }
}

pub(super) fn accept(tx: &Transaction<'_>, manifest: &CollectionManifest) -> Result<()> {
    let capture_id = &manifest.capture.observation_id;
    let reserved_feed: Option<String> = tx
        .query_row("SELECT feed_id FROM file_feed_heads WHERE pending_capture=?1", [capture_id], |row| row.get(0))
        .optional()
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    let range = manifest.description.as_ref().and_then(|source| source.observation.file_feed_range());
    let range = match (reserved_feed, range) {
        (None, None) => return Ok(()),
        (Some(id), Some(range)) if id == range.feed_id => range,
        _ => return Err(locate_error!(DeliveryProblem::Integrity.error())),
    };
    if range.bytes_read().is_none() || position(tx, &range.feed_id)? != range.previous {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    }
    let updated = tx
        .execute(
            "UPDATE file_feed_heads SET position=?1,pending_capture=NULL WHERE feed_id=?2 AND pending_capture=?3",
            params![journal::encode(&range.end)?, range.feed_id, capture_id],
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    if updated != 1 {
        return Err(locate_error!(DeliveryProblem::Conflict.error()));
    }
    Ok(())
}

pub(super) fn abandon(tx: &Transaction<'_>, capture_id: &str) -> Result<()> {
    tx.execute("DELETE FROM file_feed_heads WHERE position IS NULL AND pending_capture=?1", [capture_id])
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    tx.execute("UPDATE file_feed_heads SET pending_capture=NULL WHERE pending_capture=?1", [capture_id])
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    Ok(())
}

pub(super) fn charged_bytes(conn: &Connection) -> Result<u64> {
    let bytes = conn.query_row(
        "SELECT coalesce(sum(length(feed_id)+length(coalesce(position,''))+length(coalesce(pending_capture,''))+128),0) FROM file_feed_heads",
        [], |row| row.get(0)).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    journal::bytes_from_sql(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbox::Files;

    fn original_fixture() -> (CollectionRequest, CollectionDescription, FileFeedRange) {
        let resource = SharedResourceIdentity {
            engine: culprit_core::engine_ids::POSTGRES,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("fixture-cluster"),
            native: NativeIdentity::new("fixture-node"),
        };
        let request = CollectionRequest {
            subject: CollectionSubject::Shared { resource: resource.clone() },
            selection: CollectionSelection::plain_snapshot(SnapshotDataset::NativeFailures),
            budget: CollectionBudget::default(),
        };
        let range = FileFeedRange {
            feed_id: digest(b"stream"),
            previous: None,
            end: FileFeedPosition {
                segment: 0,
                file_id: digest(b"file-id"),
                offset: 3,
                anchor: digest(b"abc"),
                sealed: false,
            },
        };
        let source = CollectionDescription {
            target: CollectionTarget::Shared(resource.clone()),
            source: range.source_id(),
            partition: SourcePartition::InstanceLocal { member: Some(resource), epoch: Some("native-start".into()) },
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::Snapshot {
                snapshot: StateSnapshotDescription {
                    dataset: SnapshotDataset::NativeFailures,
                    observed_from: "2026-11-28T01:00:00Z".into(),
                    observed_until: "2026-11-28T01:00:01Z".into(),
                    records: 0,
                    sources: vec![StateSourceCoverage::collected("native-failures".into(), 0)],
                },
                header: Some(SnapshotCaptureHeader::FileFeed(Box::new(range.clone()))),
                scope: None,
            },
        };
        (request, source, range)
    }

    #[test]
    fn older_outbox_is_refused_without_changing_the_journal() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("outbox");
        let files = Files::create(crate::capture::test_capture_admission(), &path, OutboxLimits::default()).unwrap();
        let id = files.journal.id.clone();
        let journal_path = path.join("journal.sqlite3");
        files.journal.conn.execute_batch("ALTER TABLE captures DROP COLUMN quarantine_rule;").unwrap();
        for version in [35, 34] {
            if version == 34 {
                files.journal.conn.execute_batch("DROP TABLE file_feed_heads;").unwrap();
            }
            files.journal.conn.pragma_update(None, "user_version", version).unwrap();
            files.journal.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);").unwrap();
            let before = std::fs::read(&journal_path).unwrap();
            for owner in [false, true] {
                let error = journal::Journal::open(&journal_path, &id, owner).err().unwrap();
                assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::UnsupportedFormat)));
                assert_eq!(error.diagnostic().unwrap().locator(), Some("outbox.journal.format_supported"));
            }
            assert_eq!(std::fs::read(&journal_path).unwrap(), before);
        }
    }

    #[test]
    fn checkpointed_format_36_is_refused_with_or_without_an_installed_worker() {
        use crate::journal_open::tests::sidecars;
        // The format-36 registration has no engine-policy field and uses the v1 policy key.
        const REGISTRATION: &str = r#"{"analyzer":{"component":"fixture-analyzer","version":"1","revision":null},"rules_version":"1","context_policy":3}"#;
        for installed in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("outbox");
            let files =
                Files::create(crate::capture::test_capture_admission(), &path, OutboxLimits::default()).unwrap();
            let connection = &files.journal.conn;
            if installed {
                let key = digest(format!(r#"["automatic-synthesis-policy-v1",{REGISTRATION}]"#).as_bytes());
                connection
                    .execute(
                        "INSERT INTO synthesis_configuration VALUES (1,?1,?2,0,0)",
                        rusqlite::params![key, REGISTRATION],
                    )
                    .unwrap();
            }
            connection.pragma_update(None, "user_version", 36).unwrap();
            connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);").unwrap();
            drop(files);
            let database = path.join("journal.sqlite3");
            let before = sidecars(&database);
            assert!(before[0].is_some());
            assert!(before[1..].iter().all(Option::is_none));
            let expected = crate::outbox::problem(OutboxProblem::UnsupportedFormat)
                .with_message("This Outbox journal uses an unsupported format.");
            for inspect in [true, false] {
                let error = if inspect {
                    Files::inspect(&path, 1, None).err().unwrap()
                } else {
                    Files::open(crate::capture::test_capture_admission(), &path).err().unwrap()
                };
                assert_eq!(error.code, expected.code);
                assert_eq!(error.detail, expected.detail);
                assert_eq!(error.message, expected.message);
                assert_eq!(error.hint, expected.hint);
                assert_eq!(error.diagnostic().unwrap().locator(), Some("outbox.journal.format_supported"));
                assert_eq!(sidecars(&database), before);
            }
        }
    }

    #[test]
    fn old_outbox_format_in_abandoned_wal_preserves_the_main_and_log_on_both_paths() {
        use crate::journal_open::tests::{assert_wal_preserved, leave_abandoned_wal, sidecars};
        for inspect in [true, false] {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("outbox");
            drop(Files::create(crate::capture::test_capture_admission(), &path, OutboxLimits::default()).unwrap());
            let database = path.join("journal.sqlite3");
            leave_abandoned_wal(&database, 37);
            let before = sidecars(&database);
            let error = if inspect {
                Files::inspect(&path, 1, None).err().unwrap()
            } else {
                Files::open(crate::capture::test_capture_admission(), &path).err().unwrap()
            };
            assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::UnsupportedFormat)));
            assert_eq!(error.diagnostic().unwrap().locator(), Some("outbox.journal.format_supported"));
            assert_eq!(error.message, "This Outbox journal uses an unsupported format.");
            assert_wal_preserved(&before, &sidecars(&database));
        }
    }

    #[test]
    fn inspecting_a_clean_outbox_does_not_create_sqlite_sidecars() {
        use crate::journal_open::tests::sidecars;
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("outbox with # and %");
        let files = Files::create(crate::capture::test_capture_admission(), &path, OutboxLimits::default()).unwrap();
        let id = files.journal.id.clone();
        drop(files);
        let database = path.join("journal.sqlite3");
        let before = sidecars(&database);
        assert!(before[1..].iter().all(Option::is_none));
        assert_eq!(Files::inspect(&path, 1, None).unwrap().outbox_id, id);
        assert_eq!(sidecars(&database), before);
    }

    #[test]
    fn crash_after_sealing_commits_the_original_and_cursor_together_and_fences_stale_retries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("outbox");
        let (request, source, range) = original_fixture();
        let mut files =
            Files::create(crate::capture::test_capture_admission(), &path, OutboxLimits::default()).unwrap();
        files.recover().unwrap();
        let reservation = files.reserve("route", &request).unwrap();
        let manifest = files.write_reserved_file_page(&reservation, source.clone(), &[]).unwrap().manifest;
        assert_eq!(manifest.status, CollectionStatus::Complete);
        let mut detached = manifest.clone();
        let SourceObservation::Snapshot { header, .. } = &mut detached.description.as_mut().unwrap().observation else {
            panic!("expected a file snapshot");
        };
        *header = None;
        let tx = files.journal.conn.transaction().unwrap();
        assert!(accept(&tx, &detached).is_err());
        tx.rollback().unwrap();
        assert!(position(&files.journal.conn, &range.feed_id).unwrap().is_none());
        drop(files);
        let mut files = Files::open(crate::capture::test_capture_admission(), &path).unwrap();
        files.recover().unwrap();
        assert_eq!(position(&files.journal.conn, &range.feed_id).unwrap(), Some(range.end.clone()));
        let committed = files.journal.capture(&manifest.capture.observation_id).unwrap();
        assert_eq!(committed.state, OutboxCaptureState::Ready);
        let retry = files.reserve("route", &request).unwrap();
        assert!(files.write_file_page(retry, source, Vec::new()).is_err());
        assert_eq!(position(&files.journal.conn, &range.feed_id).unwrap(), Some(range.end));
    }
    #[tokio::test]
    async fn fenced_archive_restores_a_lost_volume_and_refuses_a_checkpoint_detached_from_its_original() {
        use crate::delivery::{
            object_store::{ObjectRecoveryStore, tests::MemoryBlobs},
            recovery::stage_and_commit,
        };
        use culprit_evidence::delivery::{contract::Contract, evidence::StreamAdvance, recovery::RecoveryRead};
        let temp = tempfile::tempdir().unwrap();
        let contract =
            Contract::new("log-pickup".into(), "shard".into(), "file:warehouse".into(), digest(b"schema")).unwrap();
        let store =
            ObjectRecoveryStore::create(std::sync::Arc::new(MemoryBlobs::default()), contract.clone()).await.unwrap();
        let fence = store.acquire().await.unwrap();
        let mut original = Outbox::create_remote(
            crate::capture::test_capture_admission(),
            &temp.path().join("original"),
            OutboxLimits::default(),
            store.id(),
        )
        .unwrap();
        original.recover().await.unwrap();
        original.begin_remote_epoch(&fence, 0).await.unwrap();
        let (request, source, range) = original_fixture();
        let manifest =
            original.reserve("route", &request).await.unwrap().finish_file_page(source, vec![]).await.unwrap();
        let prepared =
            original.delivery().prepare(&manifest.capture.observation_id, contract.clone(), vec![]).await.unwrap();
        let advance = StreamAdvance::from_file_range(&range).unwrap();
        assert_eq!(prepared.manifest().advances, vec![advance.clone()]);
        let mut detached = prepared.manifest().clone();
        detached.advances.clear();
        assert!(detached.validate().is_err());
        let committed = stage_and_commit(&store, &fence, None, &prepared).await.unwrap();
        assert_eq!(committed.manifest().capture, manifest.capture);
        use culprit_core::evidence::test_support::JsonProjection;
        use culprit_evidence::analytical::catalog::PhysicalCatalog;
        use culprit_evidence::analytical::publication;
        let catalog = PhysicalCatalog::<JsonProjection>::new().unwrap();
        let public = publication::input(&catalog, &committed).unwrap();
        let context = &public["source"]["observation"];
        assert_eq!(context["kind"], "file-feed");
        assert_eq!(context["data"]["bytes"], 3);
        assert_eq!(context["data"]["sealed"], false);
        assert!(!public.to_string().contains(&range.end.anchor));
        assert!(!public.to_string().contains(&range.end.file_id));
        assert_eq!(store.checkpoint(&advance.stream_key).await.unwrap(), Some(advance.next));
        let mut fresh = Outbox::create_remote(
            crate::capture::test_capture_admission(),
            &temp.path().join("replacement"),
            OutboxLimits::default(),
            store.id(),
        )
        .unwrap();
        fresh.recover().await.unwrap();
        fresh.restore_file_feed(&range.feed_id, &store).await.unwrap();
        assert_eq!(fresh.file_feed_position(&range.feed_id).await.unwrap(), Some(range.end));
    }
}
