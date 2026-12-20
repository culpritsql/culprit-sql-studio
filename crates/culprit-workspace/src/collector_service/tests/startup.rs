use super::super::sources::enable_collection;
use super::*;
use crate::collector::delivery::object_store::memory_fixture::MemoryBlobs;
use crate::collector::{delivery::journal::DeliveryJournal, synthesis::SynthesisTurn};
use culprit_model::error_detail::{CollectionStop, OutboxProblem};
use culprit_protocol::CollectionSubject;
use std::time::Duration;

mod collection;

async fn provision(config: &CollectorConfig) -> (CollectorRuntime, OpenAdapters) {
    let runtime = CollectorRuntime::empty(Arc::new(culprit_portable_roster::builtin_roster()))
        .with_recovery_provider(Arc::new(ExternalRecovery::new(MemoryBlobs::default())))
        .unwrap();
    let adapters = ConfiguredAdapters::new(config, SourceMode::Collect, &runtime)
        .unwrap()
        .open(RecoveryStart::Initialize)
        .await
        .unwrap();
    (runtime, adapters)
}

fn create_outbox(config: &CollectorConfig, workspace: &Workspace, store_id: &str) -> Outbox {
    crate::private_fs::create_dir(&config.state).unwrap();
    Outbox::create_remote(workspace.capture_admission(), &config.state.join("outbox"), config.limits.clone(), store_id)
        .unwrap()
}

#[derive(Default)]
struct EnrollmentReporter {
    cancellation: CancellationToken,
    calls: AtomicUsize,
    stop: bool,
}

impl ServiceReporter for EnrollmentReporter {
    fn enrollment(&self, summary: &MonitoringEnrollmentSummary) -> Result<()> {
        assert_eq!(summary.assigned_targets, 1);
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.stop {
            self.cancellation.cancel();
        }
        Ok(())
    }

    fn source_paused(&self, _: &culprit_model::Error) -> Result<()> {
        panic!("no source debt on a fresh outbox")
    }

    fn collection(&self, _: &FleetCollectionEvent) -> Result<()> {
        panic!("collection after cancelled enrollment")
    }

    fn delivery(&self, _: Option<&DeliveryEntry>, _: Result<DeliveryEntry>) -> Result<()> {
        panic!("delivery after cancelled enrollment")
    }
}

#[tokio::test]
async fn foreign_namespace_cannot_bind_local_journals_or_advance_its_fence() {
    for survivor in ["outbox", "delivery", "archive"] {
        restart_with_one_survivor(survivor).await;
    }
}

async fn restart_with_one_survivor(survivor: &str) {
    let root = tempfile::tempdir().unwrap();
    let mut config = external_config(root.path());
    config.health_listen.set_port(0);
    let (original, local) = provision(&config).await;
    let (foreign, other) = provision(&config).await;
    let (owner, _) = local.recovery.root().await.unwrap();
    let (before, etag) = other.recovery.root().await.unwrap();
    assert_eq!(owner.contract, before.contract);
    assert_ne!(owner.store_id, before.store_id);

    if survivor == "outbox" {
        drop(create_outbox(&config, &local.workspace, &owner.store_id));
    } else {
        crate::private_fs::create_dir(&config.state).unwrap();
        let journal = DeliveryJournal::create(&config.state.join(survivor), owner.contract.clone()).unwrap();
        journal.bind_store(&owner.store_id).await.unwrap();
    }
    let rejected = EnrollmentReporter::default();
    let error =
        foreign.run(&config, SourceMode::Collect, &rejected.cancellation, Some(1), &rejected).await.unwrap_err();
    assert_eq!(error.detail, DeliveryProblem::DestinationChanged.error().detail);
    assert_eq!(rejected.calls.load(Ordering::SeqCst), 0);
    let (after, current_etag) = other.recovery.root().await.unwrap();
    assert_eq!(after.epoch, before.epoch);
    assert_eq!(current_etag, etag);

    for missing in ["outbox", "archive", "delivery"].into_iter().filter(|item| *item != survivor) {
        assert!(!config.state.join(missing).exists(), "unexpected {missing} with surviving {survivor}");
    }

    // Any local state bound to the foreign namespace would reject this restart.
    let resumed = EnrollmentReporter { stop: true, ..Default::default() };
    let summary = original.run(&config, SourceMode::Collect, &resumed.cancellation, Some(1), &resumed).await.unwrap();
    assert_eq!(resumed.calls.load(Ordering::SeqCst), 1);
    assert_eq!(summary.attempts, 0);
    assert_eq!(local.recovery.root().await.unwrap().0.epoch, owner.epoch + 1);
    assert!(!config.state.join("fleet").exists());
    assert!(!config.state.join("scratch").exists());
}

fn run_for<'a>(
    config: &'a CollectorConfig,
    health: &'a CollectorHealth,
    reporter: &'a EnrollmentReporter,
) -> ServiceRun<'a> {
    ServiceRun {
        config,
        mode: SourceMode::Collect,
        max_work: None,
        cancellation: &reporter.cancellation,
        observed: ObservedReporter { health, delegate: reporter },
    }
}

#[tokio::test]
async fn only_live_enrollment_with_work_can_promote_a_diagnostic_epoch() {
    let root = tempfile::tempdir().unwrap();
    let config = external_config(root.path());
    let (runtime, adapters) = provision(&config).await;
    let health = CollectorHealth::for_assignments(&config.inventory, &config.shard).unwrap();
    let reporter = EnrollmentReporter::default();
    let automatic = synthesis::configured(&runtime, &adapters.workspace).unwrap();
    let (mut recovered, _journals) = restore::recover(
        &run_for(&config, &health, &reporter),
        adapters.workspace.capture_admission(),
        &adapters.recovery,
        &adapters.contract,
        &automatic,
    )
    .await
    .unwrap()
    .unwrap();
    let mut enrollment = monitoring::Enrollment::resolve(&adapters.workspace, &config).unwrap();
    let request = activity();

    // Native admission is in memory. Keep the same writer across every activation attempt.
    for already_cancelled in [true, false] {
        let cancelled = EnrollmentReporter { stop: true, ..Default::default() };
        if already_cancelled {
            cancelled.cancellation.cancel();
        }
        enable_collection(&run_for(&config, &health, &cancelled), &enrollment, &mut recovered).await.unwrap();
        assert_eq!(cancelled.calls.load(Ordering::SeqCst), usize::from(!already_cancelled));
        let error = recovered.outbox.reserve("fixture", &request).await.err().unwrap();
        assert_eq!(error.detail, OutboxProblem::RecoveryRequired.error().detail);
    }

    let inventory = enrollment.inventory.take().unwrap();
    enable_collection(&run_for(&config, &health, &reporter), &enrollment, &mut recovered).await.unwrap();
    let error = recovered.outbox.reserve("fixture", &request).await.err().unwrap();
    assert_eq!(error.detail, OutboxProblem::RecoveryRequired.error().detail);
    enrollment.inventory = Some(inventory);
    enable_collection(&run_for(&config, &health, &reporter), &enrollment, &mut recovered).await.unwrap();
    recovered.outbox.reserve("fixture", &request).await.unwrap();
}

fn activity() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_activity(),
        budget: Default::default(),
    }
}

#[derive(Default)]
struct DeliveryObserver {
    cancellation: CancellationToken,
    pauses: AtomicUsize,
    turns: AtomicUsize,
}

impl DeliveryObserver {
    async fn run_until_settled(
        &self,
        runtime: &CollectorRuntime,
        config: &CollectorConfig,
        mode: SourceMode,
        limit: Option<u32>,
    ) -> Result<FleetSummary> {
        // Recovery opens and syncs real journals. Its elapsed time is not the shutdown time.
        const STARTUP_WATCHDOG: Duration = Duration::from_secs(120);
        const SHUTDOWN_WATCHDOG: Duration = Duration::from_secs(10);

        let service = runtime.run(config, mode, &self.cancellation, limit, self);
        tokio::pin!(service);
        tokio::select! {
            result = &mut service => return result,
            _ = self.cancellation.cancelled() => {},
            _ = tokio::time::sleep(STARTUP_WATCHDOG) => {
                panic!("{mode:?} with limit {limit:?} never stopped or reached offline analysis");
            }
        }
        tokio::time::timeout(SHUTDOWN_WATCHDOG, service).await.expect("delivery must settle after cancellation")
    }
}

impl ServiceReporter for DeliveryObserver {
    fn enrollment(&self, _: &MonitoringEnrollmentSummary) -> Result<()> {
        panic!("source enrollment during delivery")
    }

    fn source_paused(&self, error: &culprit_model::Error) -> Result<()> {
        assert_eq!(error.detail, CollectionStop::CancellationUnconfirmed.error().detail);
        self.pauses.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn collection(&self, _: &FleetCollectionEvent) -> Result<()> {
        panic!("unexpected source work")
    }

    fn delivery(&self, _: Option<&DeliveryEntry>, result: Result<DeliveryEntry>) -> Result<()> {
        result.map(|_| ())
    }

    fn synthesis(&self, _: &SynthesisTurn) -> Result<()> {
        self.turns.fetch_add(1, Ordering::SeqCst);
        self.cancellation.cancel();
        Ok(())
    }
}

#[tokio::test]
async fn incompatible_limits_reject_startup_before_replaying_an_interrupted_capture() {
    let root = tempfile::tempdir().unwrap();
    let mut config = external_config(root.path());
    config.health_listen.set_port(0);
    let (runtime, local) = provision(&config).await;
    let (owner, _) = local.recovery.root().await.unwrap();
    {
        let mut outbox = create_outbox(&config, &local.workspace, &owner.store_id);
        outbox.recover().await.unwrap();
        let fence = local.recovery.acquire().await.unwrap();
        outbox.begin_remote_epoch(&fence, owner.high_sequence).await.unwrap();
        outbox.reserve("fixture", &activity()).await.unwrap();
    }
    let (_, etag) = local.recovery.root().await.unwrap();
    config.limits.max_captures += 1;
    let reporter = EnrollmentReporter::default();
    let error =
        runtime.run(&config, SourceMode::Collect, &reporter.cancellation, Some(1), &reporter).await.unwrap_err();
    assert_eq!(error.detail, DeliveryProblem::InvalidContract.error().detail);
    assert_eq!(local.recovery.root().await.unwrap().1, etag);
    assert!(!config.state.join("delivery").exists());
    assert!(!config.state.join("archive").exists());
    let mut outbox = Outbox::open(local.workspace.capture_admission(), &config.state.join("outbox")).unwrap();
    assert_eq!(outbox.recover().await.unwrap().interrupted, 1);
}

#[tokio::test]
async fn recovered_source_debt_blocks_bounded_capture_and_keeps_delivery_and_analysis_available() {
    let root = tempfile::tempdir().unwrap();
    let mut config = external_config(root.path());
    config.health_listen.set_port(0);
    let (runtime, local) = provision(&config).await;
    let (owner, _) = local.recovery.root().await.unwrap();
    {
        let mut outbox = create_outbox(&config, &local.workspace, &owner.store_id);
        outbox.recover().await.unwrap();
        let fence = local.recovery.acquire().await.unwrap();
        outbox.begin_remote_epoch(&fence, owner.high_sequence).await.unwrap();
        let mut active = outbox.reserve("fixture", &activity()).await.unwrap();
        active.source_started().await.unwrap();
        // Simulate process loss before the source reported quiescence.
    }
    config.credentials.remove("source");
    assert!(runtime.validate(&config).is_err(), "offline validation must still resolve every source");
    for (mode, limit) in [(SourceMode::Collect, Some(1)), (SourceMode::Collect, None), (SourceMode::DeliveryOnly, None)]
    {
        let observer = DeliveryObserver::default();
        let result = observer.run_until_settled(&runtime, &config, mode, limit).await;
        if mode == SourceMode::Collect {
            assert_eq!(result.unwrap_err().detail, CollectionStop::CancellationUnconfirmed.error().detail);
        } else {
            assert_eq!(result.unwrap().attempts, 0);
        }
        let paused = mode == SourceMode::Collect && limit.is_none();
        assert_eq!(observer.pauses.load(Ordering::SeqCst), usize::from(paused));
        assert_eq!(observer.turns.load(Ordering::SeqCst), usize::from(limit.is_none()));
        assert!(!config.state.join("fleet").exists());
    }
    let mut outbox = Outbox::open(local.workspace.capture_admission(), &config.state.join("outbox")).unwrap();
    assert_eq!(outbox.recover().await.unwrap().source_debts, 1);
}
