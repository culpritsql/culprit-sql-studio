//! Completed population receipts precede any recovery work, including after actual local eviction.

use super::*;
use crate::collector::delivery::object_store::{NativeRecovery, ObjectRecoveryStore, files::FileObjects};
use crate::collector::delivery::recovery::*;
use crate::collector::delivery::sink::PublishedRange;
use crate::collector::fleet::investigations::planning::{Questions, prepare};
use culprit_core::evidence::NativeRange;
use culprit_core::evidence::RangeManifest;
use culprit_core::evidence::RecoveryPage;
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::heads::DiagnosticHeadPage;
use culprit_evidence::delivery::{mutations::*, recovery::*};
use culprit_model::{CaptureIdentity, error_detail::OutboxProblem, plan::digest};
use culprit_model::{ErrorDetail, Result};
use culprit_protocol::{CapturedRange, DiagnosticCaptureRef, OutboxCaptureState};
use std::{path::Path, sync::atomic::AtomicUsize, time::Duration};
use tokio_util::sync::CancellationToken;

struct ReadProbe<'a> {
    store: &'a ObjectRecoveryStore,
    manifests: AtomicUsize,
    objects: AtomicUsize,
}

impl ReadProbe<'_> {
    fn counts(&self) -> [usize; 2] {
        [self.manifests.load(Ordering::SeqCst), self.objects.load(Ordering::SeqCst)]
    }
}

#[async_trait::async_trait]
impl RecoveryStore<NativeRange> for ReadProbe<'_> {
    async fn diagnostic_original_groups(
        &self,
        keys: &[String],
    ) -> Result<culprit_evidence::delivery::originals::OriginalHistoryLookup> {
        self.store.diagnostic_original_groups(keys).await
    }

    async fn diagnostic_input_pending(&self, input: &DiagnosticCaptureRef, version: u32) -> Result<bool> {
        self.manifests.fetch_add(1, Ordering::SeqCst);
        self.store.diagnostic_input_pending(input, version).await
    }
    async fn checkpoint_head(&self) -> Result<Option<String>> {
        panic!("planning does not enumerate history")
    }
    async fn captured_range(&self, _: &CapturedRange) -> Result<Option<CaptureIdentity>> {
        panic!("no native discovery")
    }
    async fn pending_ranges(&self, _: Option<&str>, _: u32, _: RecoveryOrder) -> Result<PendingPage> {
        panic!("no delivery enumeration")
    }
    async fn pending_diagnostic_inputs(&self, _: Option<&str>, _: u32) -> Result<RecoveryPage> {
        panic!("checkpoint already selected")
    }
    async fn diagnostic_heads(&self, _: Option<&str>, _: u32) -> Result<DiagnosticHeadPage> {
        panic!("checkpoint already local")
    }

    async fn retire(&self, _: &Fence, _: &PublishedRange) -> Result<()> {
        panic!("planning never retires evidence")
    }
}
#[async_trait::async_trait]
impl culprit_evidence::delivery::recovery::RecoveryRead<NativeRange> for ReadProbe<'_> {
    fn id(&self) -> &str {
        self.store.id()
    }
    async fn load(&self, range_id: &str) -> Result<RangeManifest> {
        self.manifests.fetch_add(1, Ordering::SeqCst);
        self.store.load(range_id).await
    }
    async fn capture_manifest(&self, capture: &CaptureIdentity) -> Result<RangeManifest> {
        self.manifests.fetch_add(1, Ordering::SeqCst);
        self.store.capture_manifest(capture).await
    }
    async fn open_object(&self, object: &PayloadObject) -> Result<RecoveryReader> {
        self.objects.fetch_add(1, Ordering::SeqCst);
        self.store.open_object(object).await
    }
}
#[async_trait::async_trait]
impl culprit_evidence::delivery::mutations::RecoveryWrite<NativeRange> for ReadProbe<'_> {
    async fn stage(&self, _: &PayloadObject, _: &Path) -> Result<StagedBatch> {
        panic!("planning is read only")
    }
    async fn earlier_commit(&self, _: &Fence, _: &RangeManifest) -> Result<Option<CommitReceipt>> {
        panic!("planning is read only")
    }
    async fn prepare(&self, _: &RangeManifest, _: &[StagedBatch]) -> Result<()> {
        panic!("planning is read only")
    }
    async fn commit(&self, _: &Fence, _: Option<&str>, _: &PreparedCommit<NativeRange>) -> Result<CommitReceipt> {
        panic!("planning is read only")
    }
}

#[tokio::test]
async fn completed_population_skips_evicted_original_before_any_archive_cost_or_source_work() {
    let archive = tempfile::tempdir().unwrap();
    let contract = Contract::new(
        "pipeline".into(),
        "one".into(),
        "file:population-stage".into(),
        digest(b"population-stage-schema"),
    )
    .unwrap();
    let store = ObjectRecoveryStore::create(
        NativeRecovery::fixture(),
        FileObjects::at(&archive.path().join("recovery")),
        contract.clone(),
    )
    .await
    .unwrap();
    let owner = store.acquire().await.unwrap();
    let mut fixture = Harness::with_archived_activity(activity(true, false), &owner).await;
    configure_recipe(&mut fixture);
    let mut runtime = Runtime::from_fixture(fixture).await;
    assert!(runtime.enroll().await);
    let admitted = intent(&runtime).await;
    let job = runtime.take_focus().await;
    let result = runtime.execute(&job).await;
    runtime.finish(result.outcome).await;
    let policies = runtime.policies();
    analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await.unwrap();
    runtime.reconcile().await;
    assert!(matches!(
        runtime.fixture.journal.focused_stage(&admitted.episode_stage_key().unwrap()).await.unwrap(),
        Some(FocusedStage::Completed)
    ));

    let mut entries = runtime.fixture.outbox.status(100, None).await.unwrap().entries;
    entries.sort_by_key(|entry| entry.capture.revision.as_ref().unwrap().sequence.parse::<u64>().unwrap());
    let mut original = None;
    for entry in entries.into_iter().filter(|entry| entry.state == OutboxCaptureState::Ready) {
        let prepared = runtime
            .fixture
            .outbox
            .delivery()
            .prepare(&entry.capture.observation_id, contract.clone(), vec![])
            .await
            .unwrap();
        let head = store.checkpoint_head().await.unwrap();
        let committed = stage_and_commit(&store, &owner, head.as_deref(), &prepared).await.unwrap();
        runtime.fixture.outbox.delivery().mark_archived(&committed).await.unwrap();
        if entry.capture == admitted.focus.activity_participant().unwrap().parent.capture {
            original = Some(committed);
        }
    }
    runtime.fixture.outbox.needs_room().await;
    assert!(runtime.fixture.outbox.delivery().evict(&original.unwrap()).await.unwrap());
    assert_eq!(
        runtime
            .fixture
            .outbox
            .diagnostic_evidence(&admitted.focus.activity_participant().unwrap().parent)
            .await
            .unwrap_err()
            .detail,
        Some(ErrorDetail::Outbox(OutboxProblem::MissingCapture))
    );
    let probe = ReadProbe { store: &store, manifests: AtomicUsize::new(0), objects: AtomicUsize::new(0) };
    let costs = runtime.fixture.backend.verified.load(Ordering::SeqCst);
    let calls = runtime.native_calls();
    for _ in 0..2 {
        let fixture = &mut runtime.fixture;
        let round = fixture.bindings.search_time.begin(Duration::MAX);
        let targets = &fixture.inventory.targets;
        let (bindings, now) = (&fixture.bindings, Duration::ZERO);
        let questions =
            Questions::new(&fixture.backend, &fixture.journal, Some(&probe), targets, bindings, &round, now);
        let prepared = prepare(questions, &mut fixture.outbox, &CancellationToken::new()).await.unwrap();
        assert!(prepared.is_empty());
    }
    assert_eq!(probe.counts(), [0, 0], "completed first-frame stages require no manifest or object GET");
    assert_eq!(runtime.fixture.backend.verified.load(Ordering::SeqCst), costs);
    assert_eq!(runtime.native_calls(), calls);
}

#[tokio::test]
async fn a_new_incident_first_capture_can_progress_after_the_earlier_population_stage_completed() {
    let mut runtime = Runtime::from_fixture(fixture(true, false).await).await;
    assert!(runtime.enroll().await);
    let original = intent(&runtime).await;
    let job = runtime.take_focus().await;
    let result = runtime.execute(&job).await;
    runtime.finish(result.outcome).await;
    let policies = runtime.policies();
    analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await.unwrap();
    runtime.reconcile().await;
    let source = &mut runtime.fixture.backend.activity.source;
    let SourceObservation::Activity { snapshot: native, .. } = &mut source.observation else { panic!() };
    let at = chrono::DateTime::parse_from_rfc3339(&native.observed_until).unwrap() + chrono::Duration::seconds(20);
    native.observed_from = at.to_rfc3339();
    native.at = native.observed_from.clone();
    native.observed_until = (at + chrono::Duration::seconds(1)).to_rfc3339();
    for row in &mut runtime.fixture.backend.activity.records {
        let TelemetryRecord::Activity(row) = row else { panic!() };
        row.key.session.generation = "2020-01-01T11:59:00.0000000".into();
        row.key.request.as_mut().unwrap().generation = "2020-01-01T11:59:01.0000000".into();
        assert!(culprit_mssql::request_work::matches_identity(
            &row.key,
            row.scope,
            row.statement_identity.as_ref().unwrap()
        ));
    }
    runtime.started -= runtime.scheduler.wait_allowed(runtime.started.elapsed(), |_| false);
    runtime.baseline().await;
    let calls = runtime.native_calls();
    // Execution independently revalidated the first qualification. Only this new enrollment adds one check.
    let cost_checks = runtime.fixture.backend.verified.load(Ordering::SeqCst);
    assert!(runtime.enroll().await);
    let next = intent(&runtime).await;
    assert_ne!(
        next.focus.activity_participant().unwrap().parent.capture_ref(),
        original.focus.activity_participant().unwrap().parent.capture_ref()
    );
    assert_ne!(next.episode_stage_key().unwrap(), original.episode_stage_key().unwrap());
    assert_eq!(runtime.fixture.backend.verified.load(Ordering::SeqCst), cost_checks + 1);
    assert_eq!(runtime.native_calls(), calls, "enrolling the independent question does not dispatch it");
}
