//! A file reader advances only with its validated original, including during crash recovery.

use super::{CaptureLease, Files, Outbox, Reservation, repository};
use crate::collector::blocking_state::WeakBlockingState;
use culprit_collector_host::outbox::records::file_feeds;
use culprit_core::telemetry::*;
use culprit_model::Result;
use culprit_model::locate_error;
use culprit_model::{
    error_detail::{CollectionStop, DeliveryProblem},
    valid_digest,
};
use culprit_protocol::{FileFeedPosition, followed_log::LogPositions};

impl Outbox {
    /// Reconcile the fenced archive checkpoints before the sources are activated. A local lead is expected when
    /// accepted originals are waiting for delivery. A restored empty volume resumes at the archived positions, also in a
    /// log that the collector finds only once it asks a server for it.
    pub async fn restore_file_feeds(
        &mut self,
        recovery: &(impl culprit_collector::delivery::recovery::StreamCheckpointRead + ?Sized),
    ) -> Result<()> {
        use culprit_evidence::delivery::evidence::StreamAdvance;
        if self.recovery_store_id() != Some(recovery.store_id()) {
            return Err(locate_error!(DeliveryProblem::DestinationChanged.error()));
        }
        let mut archived = Vec::new();
        for (key, encoded) in recovery.stream_checkpoints().await? {
            let Some(id) = StreamAdvance::feed_of_key(&key) else { continue };
            let position: FileFeedPosition = repository::decode(&encoded)?;
            if !position.is_valid() {
                return Err(locate_error!(DeliveryProblem::Integrity.error()));
            }
            archived.push((id.to_owned(), position));
        }
        let restore = move |files: &mut Files| {
            files.journal.with_tx(|tx| archived.iter().try_for_each(|(id, at)| file_feeds::restore(tx, id, at)))
        };
        self.files.run(|| restore).await
    }

    pub async fn file_feed_position(&self, feed_id: &str) -> Result<Option<FileFeedPosition>> {
        if !valid_digest(feed_id) {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        self.files
            .run(|| {
                let feed_id = feed_id.to_owned();
                move |files| files.journal.with_conn(|conn| file_feeds::position(conn, &feed_id))
            })
            .await
    }
}

/// Lends a source that reads through a connection the positions of this outbox, for the one capture that it fills. A
/// provider stays open after its capture and may still have them. That must not keep the files of a closed outbox, because
/// nobody else could open it then.
struct CapturePositions {
    files: WeakBlockingState<Files>,
    observation_id: String,
}

#[async_trait::async_trait]
impl LogPositions for CapturePositions {
    async fn go_on(&self, feed_id: &str) -> Result<Option<FileFeedPosition>> {
        if !valid_digest(feed_id) {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        let files = self.files.upgrade().ok_or_else(|| locate_error!(CollectionStop::SourceNotReady.error()))?;
        files
            .run(|| {
                let (feed, capture) = (feed_id.to_owned(), self.observation_id.clone());
                move |files| files.journal.with_tx(|tx| file_feeds::go_on(tx, &feed, &capture))
            })
            .await
    }
}

impl CaptureLease<'_> {
    /// How far the logs were read that the source of this capture may find.
    pub fn log_positions(&self) -> std::sync::Arc<dyn LogPositions> {
        let observation_id = self.identity().observation_id.clone();
        std::sync::Arc::new(CapturePositions { files: self.outbox.files.downgrade(), observation_id })
    }
}

impl Files {
    pub(super) fn write_file_page(
        &mut self,
        reservation: Reservation,
        source: CollectionDescription,
        records: Vec<TelemetryRecord>,
    ) -> Result<crate::collector::capture::CaptureResult> {
        let written = self.write_reserved_file_page(&reservation, source, &records);
        self.finish(reservation)?;
        written
    }

    fn write_reserved_file_page(
        &mut self,
        reservation: &Reservation,
        source: CollectionDescription,
        records: &[TelemetryRecord],
    ) -> Result<crate::collector::capture::CaptureResult> {
        let capture = &reservation.entry;
        let range =
            source.observation.file_feed_range().ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
        source.matches_request(&capture.request)?;
        if capture.request.collection().streams().len() != 1 {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        self.journal.with_tx(|tx| {
            file_feeds::reserve(tx, &range.feed_id, range.previous.as_ref(), &capture.identity.observation_id)
        })?;
        let mut files = crate::collector::record_verification::create_bound(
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

#[cfg(test)]
mod tests {
    use culprit_model::{
        coverage::StateSourceCoverage,
        error_detail::OutboxProblem,
        identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
        plan::digest,
        time::SourceContinuity,
    };
    use culprit_protocol::{
        CollectionBudget, CollectionStatus, CollectionSubject, CollectionTarget, FileFeedPosition, FileFeedRange,
        OutboxCaptureState, OutboxLimits, SourcePartition,
    };

    use super::*;
    use crate::collector::{analytical::test_support::CurrentRoute, outbox::Files};

    fn original_fixture() -> (CollectionRequest, CollectionDescription, FileFeedRange) {
        let resource = SharedResourceIdentity {
            engine: culprit_portable_roster::builtin_roster().engines().next().unwrap().id(),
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
            from: None,
            end: FileFeedPosition {
                segment: 0,
                file_id: digest(b"file-id"),
                offset: 3,
                anchor: digest(b"abc"),
                sealed: false,
                began: None,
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
        let files =
            Files::create(crate::collector::capture::test_capture_admission(), &path, OutboxLimits::default()).unwrap();
        let id = files.journal.id().to_owned();
        let journal_path = path.join("journal.sqlite3");
        files.journal.test_conn().execute_batch("ALTER TABLE captures DROP COLUMN quarantine_rule;").unwrap();
        for version in [35, 34] {
            if version == 34 {
                files.journal.test_conn().execute_batch("DROP TABLE file_feed_heads;").unwrap();
            }
            files.journal.test_conn().pragma_update(None, "user_version", version).unwrap();
            files.journal.test_conn().execute_batch("PRAGMA wal_checkpoint(TRUNCATE);").unwrap();
            let before = std::fs::read(&journal_path).unwrap();
            for owner in [false, true] {
                let error = repository::Journal::open(&journal_path, &id, owner).err().unwrap();
                assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::UnsupportedFormat)));
                assert_eq!(error.diagnostic().unwrap().locator_in_test(), Some("outbox.journal.format_supported"));
            }
            assert_eq!(std::fs::read(&journal_path).unwrap(), before);
        }
    }

    #[test]
    fn checkpointed_format_36_is_refused_with_or_without_an_installed_worker() {
        use crate::collector::journal_open::tests::sidecars;
        // The format-36 registration has no engine-policy field and uses the v1 policy key.
        const REGISTRATION: &str = r#"{"analyzer":{"component":"fixture-analyzer","version":"1","revision":null},"rules_version":"1","context_policy":3}"#;
        for installed in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("outbox");
            let files =
                Files::create(crate::collector::capture::test_capture_admission(), &path, OutboxLimits::default())
                    .unwrap();
            let connection = files.journal.test_conn();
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
            let expected = crate::collector::outbox::problem(OutboxProblem::UnsupportedFormat);
            let says = format!("wrote {} (format 36, this version needs ", database.display());
            for inspect in [true, false] {
                let error = if inspect {
                    Files::inspect(&path, 1, None).err().unwrap()
                } else {
                    Files::open(crate::collector::capture::test_capture_admission(), &path).err().unwrap()
                };
                assert_eq!(error.code, expected.code);
                assert_eq!(error.detail, expected.detail);
                assert!(error.message.contains(&says), "{}", error.message);
                assert_eq!(error.hint, expected.hint);
                assert_eq!(error.diagnostic().unwrap().locator_in_test(), Some("outbox.journal.format_supported"));
                assert_eq!(sidecars(&database), before);
            }
        }
    }

    #[tokio::test]
    async fn old_outbox_format_in_abandoned_wal_preserves_the_main_and_log_on_both_paths() {
        use crate::collector::journal_open::tests::{assert_wal_preserved, leave_abandoned_wal, sidecars};
        for inspect in [true, false] {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("outbox");
            drop(
                Files::create(crate::collector::capture::test_capture_admission(), &path, OutboxLimits::default())
                    .unwrap(),
            );
            let database = path.join("journal.sqlite3");
            leave_abandoned_wal(&database, 37).await;
            let before = sidecars(&database);
            let error = if inspect {
                Files::inspect(&path, 1, None).err().unwrap()
            } else {
                Files::open(crate::collector::capture::test_capture_admission(), &path).err().unwrap()
            };
            assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::UnsupportedFormat)));
            assert_eq!(error.diagnostic().unwrap().locator_in_test(), Some("outbox.journal.format_supported"));
            assert!(error.message.contains("(format 37, this version needs "), "{}", error.message);
            assert_wal_preserved(&before, &sidecars(&database));
        }
    }

    #[test]
    fn inspecting_a_clean_outbox_does_not_create_sqlite_sidecars() {
        use crate::collector::journal_open::tests::sidecars;
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("outbox with # and %");
        let files =
            Files::create(crate::collector::capture::test_capture_admission(), &path, OutboxLimits::default()).unwrap();
        let id = files.journal.id().to_owned();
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
            Files::create(crate::collector::capture::test_capture_admission(), &path, OutboxLimits::default()).unwrap();
        files.recover().unwrap();
        let reservation = files.reserve("route", &request).unwrap();
        let manifest = files.write_reserved_file_page(&reservation, source.clone(), &[]).unwrap().manifest;
        assert_eq!(manifest.status, CollectionStatus::Complete);
        let mut detached = manifest.clone();
        let SourceObservation::Snapshot { header, .. } = &mut detached.description.as_mut().unwrap().observation else {
            panic!("expected a file snapshot");
        };
        *header = None;
        assert!(
            files
                .journal
                .with_accounted_tx(|tx| crate::collector::outbox::domain::accept_file_feed(tx, &detached))
                .is_err()
        );
        assert!(files.journal.with_conn(|conn| file_feeds::position(conn, &range.feed_id)).unwrap().is_none());
        drop(files);
        let mut files = Files::open(crate::collector::capture::test_capture_admission(), &path).unwrap();
        files.recover().unwrap();
        assert_eq!(
            files.journal.with_conn(|conn| file_feeds::position(conn, &range.feed_id)).unwrap(),
            Some(range.end.clone())
        );
        let committed = files.journal.capture(&manifest.capture.observation_id).unwrap();
        assert_eq!(committed.state, OutboxCaptureState::Ready);
        let retry = files.reserve("route", &request).unwrap();
        assert!(files.write_file_page(retry, source, Vec::new()).is_err());
        assert_eq!(
            files.journal.with_conn(|conn| file_feeds::position(conn, &range.feed_id)).unwrap(),
            Some(range.end)
        );
    }
    #[tokio::test]
    async fn fenced_archive_restores_a_lost_volume_and_refuses_a_checkpoint_detached_from_its_original() {
        use crate::collector::delivery::{
            object_store::{NativeRecovery, ObjectRecoveryStore, tests::MemoryBlobs},
            recovery::stage_and_commit,
        };
        use culprit_evidence::delivery::{contract::Contract, evidence::StreamAdvance, recovery::RecoveryRead};
        let temp = tempfile::tempdir().unwrap();
        let contract =
            Contract::new("log-pickup".into(), "shard".into(), "file:warehouse".into(), digest(b"schema")).unwrap();
        let store = ObjectRecoveryStore::create(
            NativeRecovery::fixture(),
            std::sync::Arc::new(MemoryBlobs::default()),
            contract.clone(),
        )
        .await
        .unwrap();
        let fence = store.acquire().await.unwrap();
        let mut original = Outbox::create_remote(
            crate::collector::capture::test_capture_admission(),
            &temp.path().join("original"),
            OutboxLimits::default(),
            store.id(),
        )
        .unwrap();
        original.recover().await.unwrap();
        original.begin_remote_epoch(&fence, 0).await.unwrap();
        let (request, source, range) = original_fixture();
        let lease = original.reserve("route", &request).await.unwrap();
        let manifest = lease.finish_file_page(source, vec![], CurrentRoute).await.unwrap().manifest;
        let prepared =
            original.delivery().prepare(&manifest.capture.observation_id, contract.clone(), vec![]).await.unwrap();
        let advance = StreamAdvance::from_file_range(&range).unwrap();
        assert_eq!(prepared.manifest().advances, vec![advance.clone()]);
        let mut detached = prepared.manifest().clone();
        detached.advances.clear();
        assert!(detached.validate().is_err());
        let committed = stage_and_commit(&store, &fence, None, &prepared).await.unwrap();
        assert_eq!(committed.manifest().capture, manifest.capture);
        use culprit_evidence::analytical::catalog::PhysicalCatalog;
        use culprit_evidence::analytical::publication;
        use culprit_evidence::analytical::test_support::JsonProjection;
        let catalog = PhysicalCatalog::<JsonProjection>::new().unwrap();
        let public = publication::input(&catalog, &committed).unwrap();
        let context = public.get("SourceDescription").unwrap().get("observation").unwrap();
        assert_eq!(context["kind"], "file-feed");
        assert_eq!(context["data"]["bytes"], 3);
        assert_eq!(context["data"]["sealed"], false);
        let published = serde_json::to_string(&public).unwrap();
        assert!(!published.contains(&range.end.anchor));
        assert!(!published.contains(&range.end.file_id));
        assert_eq!(store.checkpoint(&advance.stream_key).await.unwrap(), Some(advance.next));
        let mut fresh = Outbox::create_remote(
            crate::collector::capture::test_capture_admission(),
            &temp.path().join("replacement"),
            OutboxLimits::default(),
            store.id(),
        )
        .unwrap();
        fresh.recover().await.unwrap();
        fresh.restore_file_feeds(&store).await.unwrap();
        assert_eq!(fresh.file_feed_position(&range.feed_id).await.unwrap(), Some(range.end));
    }
}
