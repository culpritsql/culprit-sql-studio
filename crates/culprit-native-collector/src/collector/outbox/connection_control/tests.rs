use super::*;
use crate::collector::capture::{self, SourceFactory};
use culprit_admission::SourceGate;
use culprit_model::{
    CaptureIdentity,
    error_detail::{CollectionStop, DeliveryProblem, OutboxProblem},
    plan::digest,
};
use culprit_mssql::resources::session_read::{NativeReadSettlement, NativeReadWorkIssue};
use culprit_portable_roster::engine_ids;
use culprit_protocol::connection_control::{
    CollectorCaptureOutcome, CollectorConnectionObservation, CollectorConnectionOriginalEvidence,
};
use culprit_protocol::{
    CollectionStatus, CollectorConnectionOutcome, OutboxCaptureState, OutboxLimits, ReadConnectionOutcome,
    ReadConnectionStage, ReadConnectionUse, SourceShutdown, SourceWorkState, TelemetryStream,
};
use culprit_read::{ReadConnectionRecorder, ReadMetricsRecorder};
use std::sync::{
    Arc,
    atomic::{AtomicU32, Ordering},
};
use tokio_util::sync::CancellationToken;

#[derive(Clone, PartialEq, Eq)]
enum Case {
    Probe { statements: Vec<String>, code: culprit_model::ErrorCode },
    FactoryFailure,
    ConnectionFailure,
    ChargedConnectionFailure,
    MissingRecorder,
    Unconfirmed,
    Partial,
}
impl Case {
    fn probe(statements: &[&str], code: culprit_model::ErrorCode) -> Self {
        Self::Probe { statements: statements.iter().map(|sql| (*sql).to_owned()).collect(), code }
    }
}

#[derive(Default)]
struct Calls {
    opens: AtomicU32,
    describes: AtomicU32,
    closes: AtomicU32,
}
struct AttemptFactory {
    case: Case,
    calls: Arc<Calls>,
}
struct AttemptSource {
    case: Case,
    calls: Arc<Calls>,
    recorder: ReadConnectionRecorder,
    statements: ReadMetricsRecorder,
}
fn original_request() -> CollectionRequest {
    super::super::tests::request()
}
#[async_trait::async_trait]
impl SourceFactory<culprit_core::telemetry::BuiltinCaptureFiles> for AttemptFactory {
    fn capture_admission(
        &self,
    ) -> std::sync::Arc<dyn crate::collector::capture::CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>>
    {
        crate::collector::capture::test_capture_admission()
    }

    async fn open(&self, _: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        self.calls.opens.fetch_add(1, Ordering::SeqCst);
        if self.case == Case::FactoryFailure {
            return Err(culprit_model::Error::new(
                culprit_model::ErrorCode::AuthFailed,
                "private-password-token-canary",
            ));
        }
        let statements = ReadMetricsRecorder::with_grammar(
            culprit_portable_roster::builtin_roster().require(&engine_ids::MSSQL).unwrap().grammar(),
        );
        Ok(Box::new(AttemptSource {
            case: self.case.clone(),
            calls: self.calls.clone(),
            recorder: Default::default(),
            statements,
        }))
    }
}
#[async_trait::async_trait]
impl CaptureSource<BuiltinCaptureFiles> for AttemptSource {
    async fn describe(&mut self) -> Result<CollectionDescription> {
        self.calls.describes.fetch_add(1, Ordering::SeqCst);
        if self.case == Case::MissingRecorder {
            return Err(culprit_model::Error::new(
                culprit_model::ErrorCode::QueryFailed,
                "private-query-failure-canary",
            ));
        }
        let attempt = self.recorder.begin();
        attempt.connection_use(ReadConnectionUse::FreshConnection);
        let phase = attempt.phase(ReadConnectionStage::Acquire, None);
        if self.case == Case::Unconfirmed {
            phase.finish(ReadConnectionOutcome::Unconfirmed);
            return Err(CollectionStop::CancellationUnconfirmed.error());
        }
        if self.case == Case::ChargedConnectionFailure {
            attempt.phase(ReadConnectionStage::Transport, None).finish(ReadConnectionOutcome::Failed {
                code: culprit_model::ErrorCode::ConnectionFailed,
                native_code: None,
            });
            phase.finish(ReadConnectionOutcome::Failed {
                code: culprit_model::ErrorCode::ConnectionFailed,
                native_code: None,
            });
            return Err(culprit_model::Error::new(
                culprit_model::ErrorCode::ConnectionFailed,
                "private-endpoint-canary",
            ));
        }
        if self.case == Case::ConnectionFailure {
            phase.finish(ReadConnectionOutcome::Failed {
                code: culprit_model::ErrorCode::AuthFailed,
                native_code: Some(18456),
            });
            return Err(culprit_model::Error::new(
                culprit_model::ErrorCode::AuthFailed,
                "private-password-token-canary",
            ));
        }
        attempt.acquired(1);
        phase.finish(ReadConnectionOutcome::Completed);
        if let Case::Probe { ref statements, code } = self.case {
            for (position, statement) in statements.iter().enumerate() {
                let id = self.statements.begin(statement).unwrap();
                let last = position + 1 == statements.len();
                let denied = last && code == culprit_model::ErrorCode::PermissionDenied;
                let progress = culprit_read::ReadProgress::default();
                let result = if denied {
                    ReadConnectionOutcome::Failed { code, native_code: Some(300) }
                } else {
                    if !last || code != culprit_model::ErrorCode::NotFound {
                        progress.rows.store(1, Ordering::SeqCst);
                        progress.bytes.store(16, Ordering::SeqCst);
                    }
                    ReadConnectionOutcome::Completed
                };
                if position == 0 {
                    attempt.phase(ReadConnectionStage::FirstQuery, Some(id.clone())).finish(result);
                }
                let outcome = culprit_read::ReadTaskOutcome { failed: denied, ..Default::default() };
                self.statements.finish(Some(&id), std::time::Duration::from_millis(4), &progress, &outcome);
            }
            return Err(culprit_model::Error::new(code, "profile"));
        }
        Ok(super::super::tests::source())
    }
    fn query_count(&self) -> u32 {
        // A pre-dispatch admission charge remains paid even when acquisition fails without a reader.
        match &self.case {
            Case::ChargedConnectionFailure => 1,
            Case::Probe { statements, .. } => statements.len() as u32,
            _ => 0,
        }
    } // This source-boundary stub performs no native SQL or connection work.
    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        let mut metrics: ReadWorkMetrics = self.statements.snapshot().unwrap().into();
        metrics.connection_work = self.recorder.snapshot().map(Box::new);
        if self.case == Case::ChargedConnectionFailure
            || matches!(&self.case, Case::Probe { statements, .. } if statements.iter().any(|sql| sql == culprit_mssql::instance::AUTHORITY_CHECKS[0]))
        {
            metrics.native_session_work =
                Some(Box::new(culprit_core::telemetry::NativeSessionReadWork::from(MssqlSessionReadWork {
                    qualification_work: None,
                    settlement: NativeReadSettlement::Quiescent,
                    issue: Some(NativeReadWorkIssue::NativeScopeUnqualified),
                    interval: None,
                })));
        }
        Some(metrics)
    }
    async fn read_page(&mut self, stream: TelemetryStream, cursor: Option<&str>) -> Result<CollectionRead> {
        if cursor.is_some() {
            return Ok(CollectionRead::Stopped(CollectionStop::Cancelled));
        }
        Ok(CollectionRead::Page { records: super::super::tests::records(stream), next_cursor: Some("partial".into()) })
    }
    async fn finish(&mut self) -> Result<SourceCompletion> {
        panic!("partial original must not claim source completion")
    }
    async fn close(&mut self) -> SourceShutdown {
        self.calls.closes.fetch_add(1, Ordering::SeqCst);
        if self.case == Case::Unconfirmed { SourceShutdown::Unconfirmed } else { SourceShutdown::Quiescent }
    }
}
async fn attempt(outbox: &mut Outbox, case: Case) -> (CaptureIdentity, Arc<Calls>) {
    let calls = Arc::new(Calls::default());
    let factory = AttemptFactory { case: case.clone(), calls: calls.clone() };
    let request = original_request();
    let mut lease = outbox
        .reserve_connection("configured-route", &request, &digest(b"exact-route"), engine_ids::MSSQL)
        .await
        .unwrap();
    let identity = lease.identity().clone();
    let directory = lease.directory().to_owned();
    let result = capture::collect(
        &SourceGate::default(),
        &factory,
        request,
        &directory,
        identity.clone(),
        &CancellationToken::new(),
        Some(&mut lease),
    )
    .await;
    let outcome = match &result {
        Ok(_) => CollectorCaptureOutcome::Returned,
        Err(error) => CollectorCaptureOutcome::Failed { code: error.code },
    };
    lease.finish_observed(outcome, 1.0).await.unwrap();
    assert_eq!(calls.opens.load(Ordering::SeqCst), 1);
    assert_eq!(calls.describes.load(Ordering::SeqCst), u32::from(case != Case::FactoryFailure));
    assert_eq!(calls.closes.load(Ordering::SeqCst), u32::from(case != Case::FactoryFailure));
    (identity, calls)
}
async fn materialized(outbox: &Outbox) -> CaptureIdentity {
    outbox.files.run(|| |files| files.materialize_connection_control().map(Option::unwrap)).await.unwrap()
}
async fn record(outbox: &mut Outbox, root: &Path, identity: &CaptureIdentity) -> CollectorConnectionObservation {
    let manifest = outbox.verify(&identity.observation_id).await.unwrap();
    assert_eq!(manifest.source_queries, 0);
    assert!(manifest.read_metrics.is_none());
    let bytes = fs::read(root.join("captures").join(&identity.observation_id).join(&manifest.files[0].file)).unwrap();
    let export: ExportedRecord = serde_json::from_slice(bytes.strip_suffix(b"\n").unwrap()).unwrap();
    let TelemetryRecord::CollectorConnection(row) = export.record else { panic!("canonical collector control row") };
    assert_eq!(manifest.description.as_ref().unwrap().target.database(), None);
    assert!(manifest.description.as_ref().unwrap().accepts_connection_attempt(&row));
    *row
}
#[tokio::test]
async fn real_preidentity_failure_and_unhooked_reader_keep_exact_failure_unknown_and_no_extra_source_calls() {
    for case in [Case::FactoryFailure, Case::ConnectionFailure, Case::MissingRecorder] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("outbox");
        let mut outbox =
            Outbox::create(crate::collector::capture::test_capture_admission(), &path, OutboxLimits::default())
                .unwrap();
        let (original, calls) = attempt(&mut outbox, case.clone()).await;
        assert_eq!(outbox.status(10, None).await.unwrap().connection_controls_pending, 1);
        let output = materialized(&outbox).await;
        let row = record(&mut outbox, &path, &output).await;
        assert_eq!(row.original.capture, original);
        assert!(row.original.manifest_sha256.is_some());
        assert_eq!(row.original_evidence, CollectorConnectionOriginalEvidence::NoNativeEvidence);
        assert_eq!(
            row.connection_outcome(),
            if case == Case::ConnectionFailure {
                CollectorConnectionOutcome::Failure
            } else {
                CollectorConnectionOutcome::Unknown
            }
        );
        assert_eq!(row.original_source_queries, Some(0));
        assert!(row.native.is_none());
        assert!(matches!(row.collector_outcome, CollectorCaptureOutcome::Failed { .. }));
        assert!(!serde_json::to_string(&row).unwrap().contains("private-password-token-canary"));
        assert_eq!(outbox.status(10, None).await.unwrap().connection_controls_pending, 0);
        assert!(outbox.files.run(|| |files| files.materialize_connection_control()).await.unwrap().is_none());
        assert_eq!(outbox.status(10, None).await.unwrap().captures, 2);
        assert_eq!(calls.opens.load(Ordering::SeqCst), 1);
    }
}
#[tokio::test]
async fn interrupted_original_without_manifest_freezes_unknown_once_and_replays_the_same_output_allocation() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("outbox");
    let mut outbox =
        Outbox::create(crate::collector::capture::test_capture_admission(), &path, OutboxLimits::default()).unwrap();
    let mut lease = outbox
        .reserve_connection("configured-route", &original_request(), &digest(b"route"), engine_ids::MSSQL)
        .await
        .unwrap();
    let original = lease.identity().clone();
    lease.source_started().await.unwrap();
    drop(lease);
    drop(outbox);
    let mut outbox = Outbox::open(crate::collector::capture::test_capture_admission(), &path).unwrap();
    outbox.recover().await.unwrap();
    let id = original.observation_id.clone();
    let (snapshot, output) = outbox
        .files
        .run(|| {
            move |files| {
                let mut pending = files.journal.with_conn(|conn| read_pending(conn, &id))?.unwrap();
                let snapshot = pending.snapshot.as_ref().unwrap().clone();
                let request = super::writer::request(&pending)?;
                let reservation = files.reserve(&pending.registration.target.name, &request)?;
                pending.output = Some(reservation.entry.identity.clone());
                assert_eq!(files.journal.with_conn(|conn| read_pending(conn, &id))?.unwrap().output, pending.output);
                Ok((snapshot, reservation.entry.identity))
            }
        })
        .await
        .unwrap();
    assert_eq!(snapshot.original.manifest_sha256, None);
    assert_eq!(snapshot.original_evidence, CollectorConnectionOriginalEvidence::ManifestUnavailable);
    assert_eq!(snapshot.source_work, SourceWorkState::Active);
    assert_eq!(snapshot.collector_outcome, CollectorCaptureOutcome::Unknown);
    assert!(snapshot.connections.is_none());
    assert!(snapshot.native.is_none());
    drop(outbox);
    let mut outbox = Outbox::open(crate::collector::capture::test_capture_admission(), &path).unwrap();
    outbox.recover().await.unwrap();
    let output_id = output.observation_id.clone();
    let (marker, pending_path) = outbox
        .files
        .run(|| {
            let id = output_id.clone();
            move |files| {
                let path = files.directory(&id)?;
                std::fs::create_dir_all(&path).unwrap();
                let marker = path.join(".manifest.json.new");
                std::fs::write(&marker, b"unfinished draft").unwrap();
                files
                    .journal
                    .test_conn()
                    .execute("UPDATE captures SET saved_id='fixture-other' WHERE observation_id=?1", [&id])
                    .unwrap();
                Ok((marker, path))
            }
        })
        .await
        .unwrap();
    assert!(outbox.files.run(|| |files| files.materialize_connection_control()).await.is_err());
    assert_eq!(std::fs::read(&marker).unwrap(), b"unfinished draft");
    assert!(!pending_path.join("manifest.json").exists());
    outbox
        .files
        .run(|| {
            move |files| {
                files
                    .journal
                    .test_conn()
                    .execute("UPDATE captures SET saved_id=NULL WHERE observation_id=?1", [&output_id])
                    .unwrap();
                Ok(())
            }
        })
        .await
        .unwrap();
    assert_eq!(materialized(&outbox).await, output);
    assert_eq!(record(&mut outbox, &path, &output).await, snapshot);
    assert_eq!(outbox.status(10, None).await.unwrap().captures, 2);
}
#[tokio::test]
async fn live_capture_is_not_recovered_by_delivery_and_unconfirmed_settlement_stays_debt() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("outbox");
    let mut outbox =
        Outbox::create(crate::collector::capture::test_capture_admission(), &path, OutboxLimits::default()).unwrap();
    outbox.recover().await.unwrap();
    let delivery = outbox.delivery();
    let mut lease = outbox
        .reserve_connection("configured-route", &original_request(), &digest(b"route"), engine_ids::MSSQL)
        .await
        .unwrap();
    lease.source_started().await.unwrap();
    assert!(delivery.next_archive().await.unwrap().is_none());
    let status = delivery.status(10, None).await.unwrap();
    assert_eq!(status.entries[0].state, OutboxCaptureState::Capturing);
    assert_eq!(status.entries[0].source_work, SourceWorkState::Active);
    let files = crate::collector::record_verification::create(
        lease.directory(),
        original_request(),
        lease.identity().clone(),
        None,
    )
    .unwrap();
    files.finish(0).unwrap();
    lease.source_closed(SourceShutdown::Quiescent).await.unwrap();
    lease
        .finish_observed(CollectorCaptureOutcome::Failed { code: culprit_model::ErrorCode::QueryFailed }, 1.0)
        .await
        .unwrap();
    materialized(&outbox).await;
    let (original, _) = attempt(&mut outbox, Case::Unconfirmed).await;
    let output = materialized(&outbox).await;
    let row = record(&mut outbox, &path, &output).await;
    assert_eq!(row.original.capture, original);
    assert_eq!(row.source_work, SourceWorkState::Unconfirmed);
    assert_eq!(row.connection_outcome(), CollectorConnectionOutcome::Unknown);
    assert_eq!(outbox.status(10, None).await.unwrap().source_debts, 1);
    assert!(outbox.reserve("next-native", &original_request()).await.is_err());
}
#[tokio::test]
async fn a_control_record_that_does_not_fit_leaves_the_archive_running() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("outbox");
    let admission = crate::collector::capture::test_capture_admission;
    let mut outbox = Outbox::create(admission(), &path, OutboxLimits::default()).unwrap();
    let ready = super::super::tests::complete(&mut outbox).await.capture;
    attempt(&mut outbox, Case::FactoryFailure).await;
    let full = serde_json::to_string(&OutboxLimits { max_captures: 2, ..Default::default() }).unwrap();
    let shrink = move |files: &mut Files| {
        files.journal.test_conn().execute("UPDATE metadata SET limits_json=?1", [full]).map_err(|_| storage())
    };
    outbox.files.run(|| shrink).await.unwrap();
    drop(outbox);
    let mut outbox = Outbox::open(admission(), &path).unwrap();
    outbox.recover().await.unwrap();
    let delivery = outbox.delivery();
    assert_eq!(delivery.next_archive().await.unwrap(), Some(ready.observation_id));
    let refusal = delivery.refusal().unwrap();
    assert_eq!(refusal.detail, Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::CapturesFull)));
    assert_eq!(delivery.status(10, None).await.unwrap().connection_controls_pending, 1);
}
#[tokio::test]
async fn control_archive_expires_only_positively_empty_preidentity_and_keeps_partial_native_originals() {
    use crate::collector::delivery::recovery::stage_and_commit;
    for case in [Case::FactoryFailure, Case::Partial, Case::Unconfirmed] {
        let root = tempfile::tempdir().unwrap();
        let (store, owner, contract, mut outbox) = super::super::tests::eviction::remote_box(root.path()).await;
        let (original, _) = attempt(&mut outbox, case.clone()).await;
        let output = materialized(&outbox).await;
        let row = record(&mut outbox, &root.path().join("outbox"), &output).await;
        let prepared = outbox.delivery().prepare(&output.observation_id, contract, vec![]).await.unwrap();
        let committed = stage_and_commit(&store, &owner, None, &prepared).await.unwrap();
        outbox.delivery().mark_archived(&committed).await.unwrap();
        let status = outbox.status(10, None).await.unwrap();
        if case == Case::FactoryFailure {
            assert_eq!(status.captures, 0);
            assert!(!root.path().join("outbox/captures").join(original.observation_id).exists());
        } else {
            assert_eq!(status.captures, 1);
            assert_eq!(status.entries[0].capture, original);
            if case == Case::Partial {
                assert_eq!(row.original_evidence, CollectorConnectionOriginalEvidence::MayContainNativeEvidence);
            } else {
                assert_eq!(status.source_debts, 1);
            }
        }
    }
}
#[tokio::test]
async fn output_headroom_refuses_before_native_open_and_pending_metadata_remains_charged_and_pinned() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("outbox");
    let mut outbox = Outbox::create(
        crate::collector::capture::test_capture_admission(),
        &path,
        OutboxLimits { max_captures: 1, ..Default::default() },
    )
    .unwrap();
    let error = outbox
        .reserve_connection("configured-route", &original_request(), &digest(b"route"), engine_ids::MSSQL)
        .await
        .err()
        .unwrap();
    assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::CapturesFull)));
    assert_eq!(outbox.status(10, None).await.unwrap().captures, 0);
    drop(outbox);
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("outbox");
    let mut outbox =
        Outbox::create(crate::collector::capture::test_capture_admission(), &path, OutboxLimits::default()).unwrap();
    let (original, _) = attempt(&mut outbox, Case::FactoryFailure).await;
    assert_eq!(outbox.delivery().eviction_candidate(&original.observation_id).await.unwrap(), Some(false));
    let id = original.observation_id;
    let charged = outbox
        .files
        .run(|| {
            move |files| {
                assert!(files.journal.with_conn(|conn| read_pending(conn, &id))?.unwrap().snapshot.is_some());
                files.journal.with_conn(record::charged_bytes)
            }
        })
        .await
        .unwrap();
    assert!(charged > 0);
}

#[tokio::test]
async fn cancelled_baseline_records_the_existing_stop_without_opening_any_native_factory() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("outbox");
    let mut outbox =
        Outbox::create(crate::collector::capture::test_capture_admission(), &path, OutboxLimits::default()).unwrap();
    let calls = Arc::new(Calls::default());
    let factory = AttemptFactory { case: Case::FactoryFailure, calls: calls.clone() };
    let request = original_request();
    let mut lease =
        outbox.reserve_connection("configured-route", &request, &digest(b"route"), engine_ids::MSSQL).await.unwrap();
    let identity = lease.identity().clone();
    let directory = lease.directory().to_owned();
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let original = capture::collect(
        &SourceGate::default(),
        &factory,
        request,
        &directory,
        identity.clone(),
        &cancelled,
        Some(&mut lease),
    )
    .await
    .unwrap();
    assert_eq!(original.status, CollectionStatus::Incomplete(CollectionStop::Cancelled));
    assert_eq!(calls.opens.load(Ordering::SeqCst), 0);
    lease.finish_observed(CollectorCaptureOutcome::Returned, 0.5).await.unwrap();
    let output = materialized(&outbox).await;
    let row = record(&mut outbox, &path, &output).await;
    assert_eq!(row.original.capture, identity);
    assert_eq!(row.original_status, Some(original.status));
    assert_eq!(row.source_work, SourceWorkState::NotStarted);
    assert_eq!(row.connection_outcome(), CollectorConnectionOutcome::Unknown);
    assert!(row.connections.is_none());
    assert!(row.native.is_none());
}

#[tokio::test]
async fn positive_empty_proof_cannot_expire_an_original_that_gained_unverified_native_bytes() {
    use crate::collector::delivery::recovery::stage_and_commit;
    for case in [Case::FactoryFailure, Case::ChargedConnectionFailure] {
        let root = tempfile::tempdir().unwrap();
        let (store, owner, contract, mut outbox) = super::super::tests::eviction::remote_box(root.path()).await;
        let (original, _) = attempt(&mut outbox, case).await;
        let output = materialized(&outbox).await;
        let original_path = root.path().join("outbox/captures").join(&original.observation_id);
        let manifest: CollectionManifest =
            serde_json::from_slice(&fs::read(original_path.join("manifest.json")).unwrap()).unwrap();
        fs::write(original_path.join(&manifest.files[0].file), b"unverified-native-bytes").unwrap();
        let prepared = outbox.delivery().prepare(&output.observation_id, contract, vec![]).await.unwrap();
        let committed = stage_and_commit(&store, &owner, None, &prepared).await.unwrap();
        assert!(outbox.delivery().mark_archived(&committed).await.is_err());
        assert_eq!(fs::read(original_path.join(&manifest.files[0].file)).unwrap(), b"unverified-native-bytes");
        assert_eq!(outbox.status(10, None).await.unwrap().captures, 2);
    }
}
#[tokio::test]
async fn acknowledged_zero_evidence_expiry_resumes_after_unlink_without_replaying_the_source() {
    use crate::collector::delivery::recovery::stage_and_commit;
    let root = tempfile::tempdir().unwrap();
    let (store, owner, contract, mut outbox) = super::super::tests::eviction::remote_box(root.path()).await;
    let (original, calls) = attempt(&mut outbox, Case::FactoryFailure).await;
    let output = materialized(&outbox).await;
    let prepared = outbox.delivery().prepare(&output.observation_id, contract, vec![]).await.unwrap();
    let committed = stage_and_commit(&store, &owner, None, &prepared).await.unwrap();
    let id = original.observation_id.clone();
    outbox.files.run(||move|files| {
        files.journal.test_conn().execute_batch(&format!("CREATE TRIGGER fail_empty_expiry BEFORE DELETE ON captures WHEN OLD.observation_id='{id}' BEGIN SELECT RAISE(FAIL,'expiry-stop'); END")).map_err(|_| storage())?;Ok(())
    }).await.unwrap();
    assert!(outbox.delivery().mark_archived(&committed).await.is_err());
    assert!(!root.path().join("outbox/captures").join(&original.observation_id).exists());
    outbox
        .files
        .run(|| {
            |files| {
                files.journal.test_conn().execute_batch("DROP TRIGGER fail_empty_expiry").map_err(|_| storage())?;
                Ok(())
            }
        })
        .await
        .unwrap();
    drop(outbox);
    let mut reopened =
        Outbox::open(crate::collector::capture::test_capture_admission(), &root.path().join("outbox")).unwrap();
    reopened.recover().await.unwrap();
    assert_eq!(calls.opens.load(Ordering::SeqCst), 1);
    assert!(!reopened.status(10, None).await.unwrap().entries.iter().any(|entry| entry.capture == original));
    assert_eq!(reopened.status(10, None).await.unwrap().connection_controls_pending, 0);
}

#[tokio::test]
async fn a_charged_failed_fresh_acquisition_expires_after_exact_control_archive_without_replaying_work() {
    use crate::collector::delivery::recovery::{RecoveryStore, stage_and_commit};
    let root = tempfile::tempdir().unwrap();
    let (store, owner, contract, mut outbox) = super::super::tests::eviction::remote_box(root.path()).await;
    let path = root.path().join("outbox");
    let (original, calls) = attempt(&mut outbox, Case::ChargedConnectionFailure).await;
    let directory = path.join("captures").join(&original.observation_id);
    let manifest: CollectionManifest =
        serde_json::from_slice(&fs::read(directory.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest.source_queries, 1, "the original admission charge must remain exact");
    assert!(manifest.description.is_none());
    let metrics = manifest.read_metrics.as_ref().unwrap();
    assert!(metrics.templates.is_empty());
    assert!(metrics.native_session_work.is_some());
    assert!(metrics.proves_pre_dispatch_connection_failure(SourceWorkState::Quiescent));
    let recorded = attempts::RecordedManifest {
        manifest: manifest.clone(),
        sha256: digest(&fs::read(directory.join("manifest.json")).unwrap()),
        intent_key: None,
        sealed: true,
    };
    assert!(evidence::still_empty(&directory, &recorded, SourceWorkState::Quiescent));
    for work in [SourceWorkState::NotStarted, SourceWorkState::Active, SourceWorkState::Unconfirmed] {
        assert!(!evidence::still_empty(&directory, &recorded, work), "{work:?}");
    }
    assert_eq!(outbox.delivery().eviction_candidate(&original.observation_id).await.unwrap(), Some(false));
    let id = original.observation_id.clone();
    let frozen = outbox
        .files
        .run(|| move |files| Ok(files.journal.with_conn(|conn| read_pending(conn, &id))?.unwrap().snapshot.unwrap()))
        .await
        .unwrap();
    drop(outbox);
    let mut outbox = Outbox::open(crate::collector::capture::test_capture_admission(), &path).unwrap();
    outbox.recover().await.unwrap();
    // Recovery authenticates settled originals; allocation still needs a fresh remote ownership claim.
    let error = outbox.files.run(|| |files| files.materialize_connection_control()).await.unwrap_err();
    assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::RecoveryRequired)));
    let stale = outbox.begin_diagnostic_epoch(&owner, 0).await.unwrap_err();
    assert_eq!(stale.detail, Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Fenced)));
    assert_eq!(outbox.status(10, None).await.unwrap().captures, 1);
    assert_eq!(outbox.status(10, None).await.unwrap().connection_controls_pending, 1);
    drop(owner);
    let owner = store.acquire().await.unwrap();
    let high_sequence = store.recover(None, 1).await.unwrap().high_sequence;
    outbox.begin_diagnostic_epoch(&owner, high_sequence).await.unwrap();
    let error = outbox.reserve("native-stays-fenced", &original_request()).await.err().unwrap();
    assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::RecoveryRequired)));
    let output = materialized(&outbox).await;
    let row = record(&mut outbox, &path, &output).await;
    assert_eq!(row, frozen, "restart must retain the exact sealed snapshot, including original clocks");
    assert_eq!(row.original.capture, original);
    assert_eq!(row.original_source_queries, Some(1));
    assert_eq!(row.original_evidence, CollectorConnectionOriginalEvidence::NoNativeEvidence);
    assert_eq!(row.connection_outcome(), CollectorConnectionOutcome::Failure);
    assert_eq!(row.source_work, SourceWorkState::Quiescent);
    assert_eq!(row.connections, metrics.connection_work.as_deref().cloned());
    assert!(row.native.is_none());
    assert!(row.original.manifest_sha256.is_some());
    assert!(!serde_json::to_string(&row).unwrap().contains("private-endpoint-canary"));
    assert_eq!(outbox.status(10, None).await.unwrap().captures, 2);
    let prepared = outbox.delivery().prepare(&output.observation_id, contract, vec![]).await.unwrap();
    let committed = stage_and_commit(&store, &owner, None, &prepared).await.unwrap();
    outbox.delivery().mark_archived(&committed).await.unwrap();
    assert_eq!(outbox.status(10, None).await.unwrap().captures, 0);
    assert!(!directory.exists());
    drop(outbox);
    let mut outbox = Outbox::open(crate::collector::capture::test_capture_admission(), &path).unwrap();
    outbox.recover().await.unwrap();
    let status = outbox.status(10, None).await.unwrap();
    assert_eq!(status.captures, 0);
    assert_eq!(status.source_debts, 0);
    assert_eq!(status.connection_controls_pending, 0);
    assert!(outbox.files.run(|| |files| files.materialize_connection_control()).await.unwrap().is_none());
    assert_eq!(calls.opens.load(Ordering::SeqCst), 1);
    assert_eq!(calls.describes.load(Ordering::SeqCst), 1);
    assert_eq!(calls.closes.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn only_the_owners_settled_profile_checks_retire_after_archive() {
    use crate::collector::delivery::recovery::stage_and_commit;
    use culprit_model::ErrorCode;
    use culprit_mssql::query_store::reads::catalog_sql::EDITION;

    use culprit_mssql::instance::AUTHORITY_CHECKS;
    const IDENTITY: &str = AUTHORITY_CHECKS[0];
    const EPOCH: &str = AUTHORITY_CHECKS[1];
    use culprit_mssql::activity::reads::IdentityDetail;
    use culprit_mssql::database_identity::{GovernanceProjection, azure_query_detail};
    use culprit_mssql::local_source::{self, Detail};
    const OTHER: &str = "SELECT /* culprit */ 1";
    let context = local_source::query(IdentityDetail::AzureDatabase, Detail::Activity);
    let database = azure_query_detail(GovernanceProjection::Identity);
    let rates = azure_query_detail(GovernanceProjection::ConfiguredLogRates);
    let configured = culprit_mssql::query_store::reads::catalog_sql::edition(GovernanceProjection::ConfiguredLogRates);
    for (statements, code, recognized) in [
        (&[EDITION] as &[&str], ErrorCode::Unsupported, true),
        (&[EDITION], ErrorCode::PermissionDenied, true),
        (&[EDITION], ErrorCode::QueryFailed, false),
        (&[OTHER], ErrorCode::Unsupported, false),
        (&AUTHORITY_CHECKS, ErrorCode::PermissionDenied, true),
        (&[EDITION, IDENTITY, EPOCH], ErrorCode::PermissionDenied, true),
        (&[OTHER, IDENTITY, EPOCH], ErrorCode::PermissionDenied, false),
        (&[IDENTITY, EPOCH, OTHER], ErrorCode::PermissionDenied, false),
        (&[IDENTITY, OTHER], ErrorCode::PermissionDenied, false),
        (&[EPOCH, IDENTITY], ErrorCode::PermissionDenied, false),
        (&AUTHORITY_CHECKS, ErrorCode::Unsupported, false),
        (&AUTHORITY_CHECKS, ErrorCode::NotFound, false),
        (&[IDENTITY, &context], ErrorCode::PermissionDenied, true),
        (&[IDENTITY, &context], ErrorCode::NotFound, true),
        (&[IDENTITY, &context], ErrorCode::QueryFailed, false),
        (&[IDENTITY, &database], ErrorCode::NotFound, false),
        (&[EDITION, &context], ErrorCode::PermissionDenied, false),
        (&[EDITION, &database], ErrorCode::PermissionDenied, true),
        (&[EDITION, &database], ErrorCode::NotFound, true),
        (&[EDITION, &rates], ErrorCode::PermissionDenied, false),
        (&[&configured, &rates], ErrorCode::PermissionDenied, true),
        (&[&configured, &database], ErrorCode::NotFound, true),
        (&[&database], ErrorCode::NotFound, true),
        (&[&database], ErrorCode::PermissionDenied, true),
    ] {
        let eligible = recognized;
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("outbox");
        let (store, owner, contract, mut outbox) = super::super::tests::eviction::remote_box(root.path()).await;
        let (original, calls) = attempt(&mut outbox, Case::probe(statements, code)).await;
        let directory = path.join("captures").join(&original.observation_id);
        let output = materialized(&outbox).await;
        let row = record(&mut outbox, &path, &output).await;
        assert_eq!(row.original.capture, original);
        assert_eq!(row.collector_outcome, CollectorCaptureOutcome::Failed { code });
        assert_eq!(row.original_source_queries, Some(statements.len() as u32));
        assert_eq!(
            row.original_evidence == CollectorConnectionOriginalEvidence::NoNativeEvidence,
            eligible,
            "{code:?}"
        );
        assert_eq!(
            row.connections.unwrap().attempts[0].phases.last().unwrap().template_id,
            Some(digest(statements[0].as_bytes()))
        );
        assert!(directory.exists());
        let prepared = outbox.delivery().prepare(&output.observation_id, contract, vec![]).await.unwrap();
        let remote = stage_and_commit(&store, &owner, None, &prepared).await.unwrap();
        assert!(directory.exists());
        outbox.delivery().mark_archived(&remote).await.unwrap();
        assert_eq!(directory.exists(), !eligible);
        assert_eq!(calls.describes.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn incomplete_or_conflicting_probe_receipts_keep_the_original() {
    use culprit_model::ErrorCode;
    use culprit_mssql::instance::AUTHORITY_CHECKS;
    use culprit_mssql::query_store::reads::catalog_sql::EDITION;
    check_probe_receipt(&[EDITION], ErrorCode::Unsupported).await;
    check_probe_receipt(&AUTHORITY_CHECKS, ErrorCode::PermissionDenied).await;
}

async fn check_probe_receipt(statements: &[&str], code: culprit_model::ErrorCode) {
    use culprit_model::ErrorCode;
    let root = tempfile::tempdir().unwrap();
    let (_store, _owner, _contract, mut outbox) = super::super::tests::eviction::remote_box(root.path()).await;
    let (original, _) = attempt(&mut outbox, Case::probe(statements, code)).await;
    let directory = root.path().join("outbox/captures").join(original.observation_id);
    let bytes = fs::read(directory.join("manifest.json")).unwrap();
    let mut recorded = attempts::RecordedManifest {
        manifest: serde_json::from_slice(&bytes).unwrap(),
        sha256: digest(&bytes),
        intent_key: None,
        sealed: true,
    };
    let proof = |recorded: &attempts::RecordedManifest| {
        let inspect = |outcome| {
            Original::failed(&directory, recorded, SourceWorkState::Quiescent).evidence(&engine_ids::MSSQL, outcome)
        };
        assert_eq!(
            inspect(CollectorCaptureOutcome::Unknown),
            CollectorConnectionOriginalEvidence::MayContainNativeEvidence
        );
        inspect(CollectorCaptureOutcome::Failed { code }) == CollectorConnectionOriginalEvidence::NoNativeEvidence
    };
    assert!(proof(&recorded));
    let failed = CollectorCaptureOutcome::Failed { code };
    for (engine, work) in [
        (&engine_ids::POSTGRES, SourceWorkState::Quiescent),
        (&engine_ids::MSSQL, SourceWorkState::Unconfirmed),
        (&engine_ids::MSSQL, SourceWorkState::Active),
    ] {
        assert_eq!(
            Original::failed(&directory, &recorded, work).evidence(engine, failed),
            CollectorConnectionOriginalEvidence::MayContainNativeEvidence
        );
    }
    recorded.sealed = false;
    assert!(!evidence::still_empty(&directory, &recorded, SourceWorkState::Quiescent));
    recorded.sealed = true;
    let clean = recorded.manifest.clone();
    let mut reject = |reason: &str, change: fn(&mut CollectionManifest)| {
        recorded.manifest = clean.clone();
        change(&mut recorded.manifest);
        assert!(!proof(&recorded), "contradictory evidence: {reason}");
    };
    fn metrics(manifest: &mut CollectionManifest) -> &mut ReadWorkMetrics {
        manifest.read_metrics.as_mut().unwrap()
    }
    reject("different statement", |manifest| {
        let work = metrics(manifest).connection_work.as_mut().unwrap();
        work.attempts[0].phases.last_mut().unwrap().template_id = Some(digest(b"other"));
    });
    reject("missing generation", |manifest| {
        metrics(manifest).connection_work.as_mut().unwrap().attempts[0].reader_generation = None;
    });
    reject("untracked work", |manifest| metrics(manifest).untracked_tasks = 1);
    reject("multiple tasks", |manifest| metrics(manifest).templates[0].completed_tasks = 2);
    reject("missing query", |manifest| manifest.source_queries += 1);
    reject("unaccounted check result", |manifest| {
        let query = metrics(manifest).templates.iter_mut().find(|q| q.failures == 0).unwrap();
        query.charged_value_bytes = "0".into();
    });
    reject("zero charge with leading zeros", |manifest| {
        let query = metrics(manifest).templates.iter_mut().find(|q| q.failures == 0).unwrap();
        query.charged_value_bytes = "00".into();
    });
    reject("conflicting refusal", |manifest| manifest.files[0].error_code = Some(ErrorCode::AuthFailed));
    reject("collected rows", |manifest| manifest.files[0].rows = 1);
    if statements.len() > 1 {
        reject("missing settlement", |manifest| metrics(manifest).native_session_work = None);
        reject("failed read decoded data", |manifest| {
            let query = metrics(manifest).templates.iter_mut().find(|q| q.failures > 0).unwrap();
            query.rows_decoded = "1".into();
            query.charged_value_bytes = "8".into();
        });
    }
    reject("unexpected native session", |manifest| {
        metrics(manifest).native_session_work =
            Some(Box::new(culprit_core::telemetry::NativeSessionReadWork::from(MssqlSessionReadWork {
                qualification_work: None,
                settlement: NativeReadSettlement::Quiescent,
                issue: Some(if manifest.source_queries == 1 {
                    NativeReadWorkIssue::NativeScopeUnqualified
                } else {
                    NativeReadWorkIssue::MissingSession
                }),
                interval: None,
            })));
    });
    recorded.manifest = clean;
    fs::write(directory.join("extra.ndjson"), b"retained").unwrap();
    assert!(!proof(&recorded));
}
