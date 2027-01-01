use super::*;
use culprit_model::error_detail::{CollectionStop, OutboxProblem};
use culprit_native_collector::collector::delivery::object_store::memory_fixture::MemoryBlobs;
use culprit_native_collector::collector::{
    delivery::journal::DeliveryJournal, outbox::CaptureRoute, synthesis::SynthesisTurn,
};
use culprit_protocol::CollectionSubject;
use std::time::Duration;

mod a_day;
#[cfg(all(feature = "mssql", debug_assertions))]
mod acceptance;
mod archive_outage;
mod collection;
mod due_polls;
mod every_analysis;
#[cfg(all(feature = "mssql-native-tests", debug_assertions))]
mod every_release;
#[cfg(all(feature = "mssql", debug_assertions))]
mod first_compile;
#[cfg(all(feature = "mssql", debug_assertions))]
mod first_hour;
#[cfg(feature = "mssql")]
mod first_minutes;
mod full_queue;
#[cfg(all(feature = "mssql", debug_assertions))]
mod hidden_start;
#[cfg(all(feature = "mssql", debug_assertions))]
mod investigation_case;
mod late_rows;
#[cfg(all(feature = "mssql", debug_assertions))]
mod listed;
#[cfg(all(feature = "mssql", debug_assertions))]
mod live_plan;
#[cfg(all(feature = "mssql", debug_assertions))]
mod long_chain;
mod lost_history;
#[cfg(all(feature = "mssql", debug_assertions))]
mod not_offered;
#[cfg(all(feature = "mssql", feature = "notify", debug_assertions))]
mod notified;
#[cfg(all(feature = "mssql", debug_assertions))]
mod one_shortage;
#[cfg(all(feature = "mssql", debug_assertions))]
mod one_target;
#[cfg(all(feature = "mssql", debug_assertions))]
mod own_server_hours;
#[cfg(all(feature = "mssql", debug_assertions))]
mod parallel_tasks;
#[cfg(all(feature = "mssql", debug_assertions))]
mod readable_copy;
#[cfg(all(feature = "mssql-native-tests", debug_assertions))]
mod real_trouble;
#[cfg(all(feature = "mssql", debug_assertions))]
mod recorded_reads;
mod returning_history;
#[cfg(all(feature = "mssql", debug_assertions))]
mod scripted_chain;
#[cfg(all(feature = "mssql", debug_assertions))]
mod scripted_deadlock;
#[cfg(all(feature = "mssql", debug_assertions))]
mod scripted_server;
mod server_clock;
mod shard;
#[cfg(all(feature = "mssql", debug_assertions))]
mod short_waits;
#[cfg(all(feature = "mssql", debug_assertions))]
mod slow_history;
#[cfg(all(feature = "mssql", debug_assertions))]
mod slow_preparation;
#[cfg(all(feature = "mssql", debug_assertions))]
mod source_away;
mod stopped_catalogs;
mod troubled_pool;
mod unfinished_restore;

async fn provision(config: &CollectorConfig) -> (CollectorRuntime, OpenAdapters<Workspace>) {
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

    fn source_notice(&self, _: &SourceNotice) -> Result<()> {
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
        drop(create_outbox(&config, &local.host, &owner.store_id));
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
    let automatic = configured(&runtime, &adapters.host).unwrap();
    let (mut recovered, _journals) = recover(
        &run_for(&config, &health, &reporter),
        adapters.host.capture_admission(),
        &adapters.recovery,
        &adapters.contract,
        &automatic,
    )
    .await
    .unwrap()
    .unwrap();
    let mut enrollment = Enrollment::resolve(&adapters.host, &config).unwrap();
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

/// Stops the service once it has done everything that `mode` promises. A bounded run has to stop by itself.
struct DeliveryObserver {
    cancellation: CancellationToken,
    mode: SourceMode,
    bounded: bool,
    holds: AtomicUsize,
    turns: AtomicUsize,
}

impl DeliveryObserver {
    fn new(mode: SourceMode, limit: Option<u32>) -> Self {
        let bounded = limit.is_some();
        Self { cancellation: CancellationToken::new(), mode, bounded, holds: 0.into(), turns: 0.into() }
    }
    fn holds(&self) -> bool {
        self.holds.load(Ordering::SeqCst) > 0
    }
    fn turned(&self) -> bool {
        self.turns.load(Ordering::SeqCst) > 0
    }
    fn count(&self, seen: &AtomicUsize) {
        seen.fetch_add(1, Ordering::SeqCst);
        if !self.bounded && self.turned() && (self.holds() || self.mode == SourceMode::DeliveryOnly) {
            self.cancellation.cancel();
        }
    }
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
        Ok(())
    }

    fn source_notice(&self, notice: &SourceNotice) -> Result<()> {
        let SourceNotice::Wait(wait) = notice else { panic!("every record can be read") };
        assert_eq!(wait.connection, "fixture");
        assert!(wait.next.is_some());
        self.count(&self.holds);
        Ok(())
    }

    fn collection(&self, _: &FleetCollectionEvent) -> Result<()> {
        panic!("unexpected source work")
    }

    fn delivery(&self, entry: Option<&DeliveryEntry>, result: Result<DeliveryEntry>) -> Result<()> {
        // No warehouse listens here, and a start first asks it for its columns.
        let unanswered = Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Transport));
        match result {
            Err(error) if entry.is_none() && error.detail == unanswered => Ok(()),
            result => result.map(|_| ()),
        }
    }

    fn synthesis(&self, _: &SynthesisTurn) -> Result<()> {
        self.count(&self.turns);
        Ok(())
    }
}

#[tokio::test]
async fn a_start_takes_the_configured_limits_unless_the_queue_holds_more() {
    let root = tempfile::tempdir().unwrap();
    let mut config = external_config(root.path());
    config.health_listen.set_port(0);
    config.limits.max_captures = 2;
    let (runtime, local) = provision(&config).await;
    let (owner, _) = local.recovery.root().await.unwrap();
    {
        let mut outbox = create_outbox(&config, &local.host, &owner.store_id);
        outbox.recover().await.unwrap();
        let fence = local.recovery.acquire().await.unwrap();
        outbox.begin_remote_epoch(&fence, owner.high_sequence).await.unwrap();
        for _ in 0..2 {
            outbox.reserve("fixture", &activity()).await.unwrap();
            assert_eq!(outbox.recover().await.unwrap().interrupted, 1);
        }
    }
    let (_, etag) = local.recovery.root().await.unwrap();
    let path = config.state.join("outbox");
    let saved = async || {
        let outbox = Outbox::open(local.host.capture_admission(), &path).unwrap();
        outbox.status(10, None).await.unwrap().limits.max_captures
    };

    config.limits.max_captures = 1;
    let reporter = EnrollmentReporter::default();
    let error =
        runtime.run(&config, SourceMode::DeliveryOnly, &reporter.cancellation, None, &reporter).await.unwrap_err();
    assert_eq!(error.diagnostic().unwrap().locator_in_test(), Some("outbox.limits.hold_the_queue"));
    assert!(error.message.contains("Captures: 2,"), "{}", error.message);
    assert_eq!(local.recovery.root().await.unwrap().1, etag, "the archive has no new owner");
    assert_eq!(saved().await, 2);

    config.limits = OutboxLimits::default();
    let observer = DeliveryObserver::new(SourceMode::DeliveryOnly, None);
    observer.run_until_settled(&runtime, &config, SourceMode::DeliveryOnly, None).await.unwrap();
    assert_eq!(saved().await, OutboxLimits::default().max_captures);
}

#[tokio::test(start_paused = true)]
async fn a_read_from_before_a_restart_holds_its_server_until_it_is_acknowledged() {
    let root = tempfile::tempdir().unwrap();
    let mut config = external_config(root.path());
    config.health_listen.set_port(0);
    let (runtime, local) = provision(&config).await;
    let (owner, _) = local.recovery.root().await.unwrap();
    {
        let mut outbox = create_outbox(&config, &local.host, &owner.store_id);
        outbox.recover().await.unwrap();
        let fence = local.recovery.acquire().await.unwrap();
        outbox.begin_remote_epoch(&fence, owner.high_sequence).await.unwrap();
        let saved = local.host.store.get("fixture").unwrap();
        let route = CaptureRoute { id: &saved.id, generation: &saved.generation };
        let mut active = outbox.reserve_saved("fixture", &activity(), route).await.unwrap();
        active.source_started().await.unwrap();
        // Simulate process loss before the source reported quiescence.
    }
    let service = collection::ActivityService::new();
    let runtime = service.serve(runtime);
    for (mode, limit) in [(SourceMode::Collect, Some(1)), (SourceMode::Collect, None), (SourceMode::DeliveryOnly, None)]
    {
        let observer = DeliveryObserver::new(mode, limit);
        let result = observer.run_until_settled(&runtime, &config, mode, limit).await;
        match limit {
            Some(_) => {
                assert_eq!(result.unwrap_err().detail, CollectionStop::CancellationUnconfirmed.error().detail)
            }
            None => assert_eq!(result.unwrap().attempts, 0),
        }
        // Delivery and analysis go on, and nothing is read from the server.
        assert_eq!(observer.holds(), mode == SourceMode::Collect);
        assert!(observer.turned() || limit.is_some());
        assert_eq!(service.opens(), 0);
    }

    // One command is enough: the queue follows the workspace's record.
    let pending = local.host.collection_admission_summary().await.unwrap();
    let observation = pending[0].status.observation_id.clone().unwrap();
    local.host.acknowledge_collection_quiescence(&observation).await.unwrap();
    let summary = service.run_once(runtime, &config).await.unwrap();
    assert_eq!((summary.attempts, summary.complete, service.opens()), (1, 1, 1));
    let mut outbox = Outbox::open(local.host.capture_admission(), &config.state.join("outbox")).unwrap();
    assert_eq!(outbox.recover().await.unwrap().source_debts, 0);
}
