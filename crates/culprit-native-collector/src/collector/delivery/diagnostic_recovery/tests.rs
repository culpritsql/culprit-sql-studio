use super::*;
use crate::capture_fixtures::investigations::investigation_fixture;
use crate::capture_fixtures::mssql_test_ext::{
    ActivityWaitFocusResult, DiagnosticFocusMssqlTestExt, PageWaitObservation,
};
use crate::collector::delivery::evidence::PreparedRange;
use crate::collector::delivery::object_store::{NativeRecovery, ObjectRecoveryStore, files::FileObjects};
use crate::collector::delivery::recovery::stage_and_commit;
use culprit_core::evidence::{CommittedRange, RangeManifest};
use culprit_core::telemetry::EngineDiagnosis;
use culprit_core::telemetry::NativeDataset;
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::mutations::Fence;
use culprit_model::{
    CaptureIdentity, coverage::StateSourceCoverage, error_detail::DeliveryProblem, plan::digest, time::SourceContinuity,
};
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql::diagnostic_report::MssqlDiagnosticReport;
use culprit_mssql::request_work::page_waits::{PageWaitRelation, PageWaitRequestState, PageWaitResolution};
use culprit_mssql_portable::reports::focus::FocusSourceState;
use culprit_protocol::{
    CollectionStatus, CollectionSubject, DiagnosticAnalysisStatus, DiagnosticEvidenceRef, SourceWorkState,
    collector_fleet::DiagnosticAttemptReceipt,
};
use std::path::Path;

mod counted_hours;
mod page_writers;
mod task_holders;

pub(super) struct CapturedInvestigation {
    pub(super) root: tempfile::TempDir,
    pub(super) store: ObjectRecoveryStore,
    owner: Fence,
    pub(super) contract: Contract,
    pub(super) episode: DiagnosticEpisode,
    intent: DiagnosticInvestigationIntent,
    pub(super) native: RangeManifest,
    original: DiagnosticEvidenceRef,
}

impl CapturedInvestigation {
    pub(super) async fn new(owned: bool) -> Self {
        let root = tempfile::tempdir().unwrap();
        let contract =
            Contract::new("pipeline".into(), "shard".into(), "file:warehouse".into(), digest(b"schema")).unwrap();
        let store = ObjectRecoveryStore::create(
            NativeRecovery::fixture(),
            FileObjects::at(&root.path().join("recovery")),
            contract.clone(),
        )
        .await
        .unwrap();
        let owner = store.acquire().await.unwrap();
        let fixture = investigation_fixture();
        let baseline = prepared(
            root.path(),
            &contract,
            fixture.baseline_record.capture.clone(),
            CollectionRequest {
                subject: CollectionSubject::Database,
                selection: CollectionSelection::plain_activity(),
                budget: Default::default(),
            },
            None,
            fixture.baseline_source.clone(),
            vec![fixture.baseline_record.record.clone()],
        );
        let committed = stage_and_commit(&store, &owner, None, &baseline).await.unwrap();
        let original = DiagnosticEvidenceRef::from_export(
            &fixture.baseline_source,
            &committed.manifest().capture_manifest_sha256,
            &fixture.baseline_record,
            0,
        )
        .unwrap();
        let episode = DiagnosticEpisode::start(
            fixture.episode.scope.clone(),
            fixture.episode.signal.clone(),
            fixture.episode.first_seen_at.clone(),
            original.clone(),
        )
        .unwrap();
        let mut intent = fixture.intent;
        intent.focus.activity_participant_mut().unwrap().parent = original.clone();
        intent.episode_id = episode.id.clone();
        intent.episode_revision = episode.revision;
        intent.qualification.measured_mut().unwrap().read_metrics.templates[0].client_elapsed_ms = 0.0;
        assert!(intent.is_valid(), "this structural fixture does not qualify any production recipe");
        let result = ActivityWaitFocusResult {
            focus: intent.focus.page_wait().unwrap().clone(),
            observed_from: "2020-01-01T12:00:01Z".into(),
            observed_until: "2020-01-01T12:00:02Z".into(),
            source: FocusSourceState::Matched,
            request: PageWaitRequestState::SameStatement,
            wait: PageWaitRelation::OriginalObserved,
            waiters: None,
        };
        let page = PageWaitObservation {
            task_wait: None,
            source: "page wait targets".into(),
            observed_from: result.observed_from.clone(),
            observed_until: result.observed_until.clone(),
            request: result.focus.participant().original.clone(),
            before_check: None,
            after_check: None,
            statement_identity: None,
            plan_identity: None,
            resource: result.focus.resource.clone(),
            observed_address: None,
            resolution: PageWaitResolution::Unavailable,
            target: None,
            index_operations: None,
            read_once: None,
        };
        assert!(result.accepts_observation(&page));
        let source = CollectionDescription {
            partition: culprit_protocol::SourcePartition::Target,
            target: intent.focus.target().clone(),
            source: "focused-pages".into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::engine_snapshot(
                StateSnapshotDescription {
                    dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
                    observed_from: result.observed_from.clone(),
                    observed_until: result.observed_until.clone(),
                    records: 1,
                    sources: vec![StateSourceCoverage::observed(page.source.clone(), 1, false)],
                },
                crate::capture_fixtures::mssql_test_ext::MssqlFact::FocusedPageWaitScope { result: Box::new(result) },
            ),
        };
        let mut capture = committed.manifest().capture.clone();
        capture.observation_id = "native-focused-result".into();
        capture.revision.as_mut().unwrap().sequence = "2".into();
        let native = prepared(
            root.path(),
            &contract,
            capture,
            CollectionRequest {
                subject: CollectionSubject::Database,
                selection: CollectionSelection::focused_wait_snapshot(
                    SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
                    Box::new(intent.focus.page_wait().unwrap().clone()),
                ),
                budget: intent.qualification.budget().clone(),
            },
            owned.then(|| DiagnosticInvestigationLineage::from_intent(&intent).unwrap()),
            source,
            vec![TelemetryRecord::Operational(culprit_core::Observation::sample(
                page.source.clone(),
                page.key().unwrap(),
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    crate::capture_fixtures::mssql_test_ext::MssqlFact::PageWait(Box::new(page)),
                )),
            ))],
        );
        let native = stage_and_commit(&store, &owner, Some(&committed.manifest().range_id), &native)
            .await
            .unwrap()
            .manifest()
            .clone();
        Self { root, store, owner, contract, episode, intent, native, original }
    }

    fn captured(&self) -> DiagnosticInvestigationEvent {
        let capture = capture_reference(&self.native).unwrap();
        DiagnosticInvestigationEvent {
            intent: Box::new(self.intent.clone()),
            attempt: Some(DiagnosticAttemptReceipt {
                capture: capture.capture.clone(),
                manifest_sha256: Some(capture.manifest_sha256.clone()),
            }),
            source_work: SourceWorkState::Quiescent,
            outcome: DiagnosticInvestigationOutcome::Captured { capture, found: None },
        }
    }

    fn revision(&self, event: DiagnosticInvestigationEvent) -> PreparedRange<NativeRange> {
        let at = "2020-01-01T12:00:03Z";
        let mut next = self.episode.clone();
        next.analysis = DiagnosticAnalysisStatus::Collecting;
        let revision = DiagnosticRevision::with_investigation(&self.episode, next, event, at).unwrap().unwrap();
        let step_id = digest(revision.id.as_bytes());
        let mut checkpoint = DiagnosticCheckpointPart {
            id: String::new(),
            controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
            target: self.intent.focus.target().clone(),
            input: self.original.capture_ref(),
            part: 0,
            parts: 1,
            watches: Default::default(),
            ended: vec![],
            recorded: vec![],
            episodes: vec![revision.episode.clone()],
        };
        checkpoint.id = checkpoint.expected_id().unwrap();
        let source = CollectionDescription {
            partition: culprit_protocol::SourcePartition::Target,
            target: self.intent.focus.target().clone(),
            source: DIAGNOSTICS_SOURCE.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::Diagnostics(DiagnosticCaptureDescription {
                refusals: Default::default(),
                controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
                parent: self.original.capture_ref(),
                step_id: step_id.clone(),
                analyzed_at: culprit_model::UtcInstant::parse(at).unwrap(),
                records: 1,
                checkpoint_records: 1,
                scope_bindings: [(revision.episode.scope.binding_key().unwrap(), revision.episode.scope.clone())]
                    .into(),
            }),
        };
        let mut capture = self.native.capture.clone();
        capture.observation_id = "derived-investigation".into();
        capture.revision.as_mut().unwrap().sequence = "3".into();
        prepared(
            self.root.path(),
            &self.contract,
            capture,
            CollectionRequest {
                subject: CollectionSubject::Database,
                selection: CollectionSelection::Diagnostics {
                    parent: self.original.capture_ref(),
                    controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
                    step_id,
                },
                budget: Default::default(),
            },
            None,
            source,
            vec![
                TelemetryRecord::Operational(culprit_core::Observation::sample(
                    DIAGNOSTICS_SOURCE,
                    revision.id.clone(),
                    culprit_core::ObservationBody::DiagnosticRevision(Box::new(revision)),
                )),
                TelemetryRecord::DiagnosticCheckpoint(checkpoint),
            ],
        )
    }

    async fn commit(&self, derived: &PreparedRange<NativeRange>) -> Result<CommittedRange> {
        stage_and_commit(&self.store, &self.owner, Some(&self.native.range_id), derived).await
    }
}

fn prepared(
    root: &Path,
    contract: &Contract,
    capture: CaptureIdentity,
    request: CollectionRequest,
    owner: Option<DiagnosticInvestigationLineage>,
    source: CollectionDescription,
    rows: Vec<TelemetryRecord>,
) -> PreparedRange<NativeRange> {
    let directory = root.join(&capture.observation_id);
    let streams = request.collection().streams();
    let mut files = crate::collector::record_verification::create(&directory, request, capture, owner).unwrap();
    files.describe(source).unwrap();
    for (index, stream) in streams.iter().enumerate() {
        let page = rows.iter().filter(|row| row.stream() == *stream).cloned().collect::<Vec<_>>();
        if !page.is_empty() {
            files.begin_page(index).unwrap();
            assert!(files.write_page(index, &page).unwrap().is_none());
        }
        files.seal(index).unwrap();
    }
    files.confirm_source(SourceCompletion::Verified).unwrap();
    let manifest = files.finish(0).unwrap();
    assert_eq!(manifest.status, CollectionStatus::Complete);
    crate::collector::outbox::prepare_native_range(&directory, &manifest, contract.clone(), vec![]).unwrap()
}

#[tokio::test]
async fn captured_event_archives_only_its_exact_owned_native_result() {
    let fixture = CapturedInvestigation::new(true).await;
    let prepared = fixture.revision(fixture.captured());
    let committed = fixture.commit(&prepared).await.unwrap();
    assert_eq!(committed.manifest(), prepared.manifest());
}

#[tokio::test]
async fn reopened_archive_keeps_the_hosts_engine_selection_through_commit() {
    use culprit_portable_roster::{builtin_subset, engine_ids};
    use std::sync::Arc;

    let fixture = CapturedInvestigation::new(true).await;
    let prepared = fixture.revision(fixture.captured());
    let engine = prepared.manifest().source.target.engine();
    let excluded = builtin_subset(&[engine_ids::SQLITE]).unwrap();
    let expected = excluded.require(&engine).unwrap_err();
    let open = |roster| {
        ObjectRecoveryStore::open(
            NativeRecovery::new(Arc::new(roster)),
            FileObjects::at(&fixture.root.path().join("recovery")),
            fixture.contract.clone(),
        )
    };
    let limited = open(excluded).await.unwrap();
    let owner = limited.acquire().await.unwrap();
    let previous = Some(fixture.native.range_id.as_str());
    let refused = stage_and_commit(&limited, &owner, previous, &prepared).await.err().unwrap();
    assert_eq!((refused.code, refused.message), (expected.code, expected.message));
    assert_eq!(limited.checkpoint_head().await.unwrap().as_deref(), previous);

    let admitted = open(builtin_subset(&[engine]).unwrap()).await.unwrap();
    let owner = admitted.acquire().await.unwrap();
    let committed = stage_and_commit(&admitted, &owner, previous, &prepared).await.unwrap();
    assert_eq!(committed.manifest(), prepared.manifest());
}

#[tokio::test]
async fn captured_event_rejects_wrong_native_digest_or_absent_or_numerically_equal_foreign_owner() {
    for mismatch in ["digest", "absent-owner", "different-owner", "different-native-kind"] {
        let fixture = CapturedInvestigation::new(mismatch != "absent-owner").await;
        let mut event = fixture.captured();
        match mismatch {
            "digest" => {
                let DiagnosticInvestigationOutcome::Captured { capture, .. } = &mut event.outcome else {
                    unreachable!()
                };
                capture.manifest_sha256 = digest(b"a different original native manifest").into();
                event.attempt.as_mut().unwrap().manifest_sha256 = Some(capture.manifest_sha256.clone());
            }
            "different-owner" => {
                event.intent.qualification.measured_mut().unwrap().read_metrics.templates[0].client_elapsed_ms = -0.0;
                assert_eq!(event.intent.as_ref(), &fixture.intent);
                assert_ne!(event.intent.key().unwrap(), fixture.intent.key().unwrap());
                assert!(
                    !fixture.native.investigation.as_ref().unwrap().matches_intent(&event.intent.focus, &event.intent),
                    "numerically equal accounting cannot replace the exact admitted intent"
                );
            }
            "different-native-kind" => {
                let capture = fixture.original.capture_ref();
                event.attempt = Some(DiagnosticAttemptReceipt {
                    capture: capture.capture.clone(),
                    manifest_sha256: Some(capture.manifest_sha256.clone()),
                });
                event.outcome = DiagnosticInvestigationOutcome::Captured { capture, found: None };
            }
            _ => {}
        }
        assert!(event.is_valid(), "the event is structurally valid; native archive binding must reject it");
        let prepared = fixture.revision(event);
        let error = fixture.commit(&prepared).await.err().expect(mismatch);
        assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Integrity)), "{mismatch}");
        assert_eq!(fixture.store.checkpoint_head().await.unwrap(), Some(fixture.native.range_id.clone()));
    }
}

#[tokio::test]
async fn captured_event_requires_native_payload_authentication_even_after_native_manifest_commit() {
    let fixture = CapturedInvestigation::new(true).await;
    let prepared = fixture.revision(fixture.captured());
    let object = &fixture.native.batches[0].object;
    let path = fixture.root.path().join("recovery").join(object);
    let mut bytes = std::fs::read(&path).unwrap();
    assert_eq!(bytes.pop(), Some(b'\n'));
    std::fs::write(path, bytes).unwrap();
    assert!(fixture.commit(&prepared).await.is_err(), "a native manifest alone cannot attest truncated payload bytes");
    assert_eq!(fixture.store.checkpoint_head().await.unwrap(), Some(fixture.native.range_id.clone()));
}

#[tokio::test]
async fn owned_report_rejects_replaced_lineage_even_when_native_payload_and_receipts_are_identical() {
    let fixture = CapturedInvestigation::new(true).await;
    let native = load_diagnostic_input(&fixture.store, &fixture.native.range_id).await.unwrap();
    let reference = DiagnosticEvidenceRef::from_export(
        &fixture.native.source,
        &fixture.native.capture_manifest_sha256,
        &native.rows[0].1,
        native.rows[0].0,
    )
    .unwrap();
    let mut episode = fixture.episode.clone();
    episode.report = Some(DiagnosticReport::Native(EngineDiagnosis::Mssql(MssqlDiagnosticReport::PageWait {
        observation: reference,
        blocking_contexts: vec![],
        after_wait: false,
    })));
    let authenticated =
        authenticate_owned_report(&fixture.store, &fixture.native, &episode, &mut BTreeSet::new()).await.unwrap();
    assert_eq!(authenticated.key().unwrap(), fixture.intent.key().unwrap());

    let mut other_intent = fixture.intent.clone();
    other_intent.qualification.measured_mut().unwrap().read_metrics.templates[0].client_elapsed_ms = -0.0;
    assert_eq!(other_intent, fixture.intent, "numeric equality cannot replace exact admission lineage");
    let mut replaced = fixture.native.clone();
    replaced.investigation = Some(DiagnosticInvestigationLineage::from_intent(&other_intent).unwrap());
    replaced.validate().unwrap();
    assert_eq!(replaced.batches, fixture.native.batches);
    assert_eq!(replaced.capture_manifest_sha256, fixture.native.capture_manifest_sha256);
    assert_eq!(capture_reference(&replaced).unwrap(), capture_reference(&fixture.native).unwrap());
    let error = authenticate_owned_report(&fixture.store, &replaced, &episode, &mut BTreeSet::new()).await.unwrap_err();
    assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
}

#[tokio::test]
async fn validation_precedence_staged_checks_receipt_before_missing_investigation_lineage() {
    let mut locators = Vec::new();
    for wrong_receipt in [false, true] {
        let fixture = CapturedInvestigation::new(false).await;
        let mut event = fixture.captured();
        if wrong_receipt {
            let DiagnosticInvestigationOutcome::Captured { capture, .. } = &mut event.outcome else { unreachable!() };
            capture.manifest_sha256 = digest(b"wrong native manifest").into();
            event.attempt.as_mut().unwrap().manifest_sha256 = Some(capture.manifest_sha256.clone());
        }
        let error = fixture.commit(&fixture.revision(event)).await.err().unwrap();
        assert_eq!(error.detail, DeliveryProblem::Integrity.error().detail);
        locators.push(error.diagnostic().and_then(|diagnostic| diagnostic.locator_in_test()).unwrap().to_owned());
        assert_eq!(fixture.store.checkpoint_head().await.unwrap(), Some(fixture.native.range_id.clone()));
    }
    assert_eq!(
        locators,
        [
            "delivery.staged_diagnostics.investigation_lineage_matches",
            "delivery.staged_diagnostics.investigation_receipt_matches",
        ]
    );
    assert_eq!(locators.iter().collect::<BTreeSet<_>>().len(), locators.len());
}
