use super::*;
use crate::{
    NewConnection, Provider, ProviderConstructionPolicy, ProviderReads, ProviderRegistration, SourceProfileAdmission,
    TelemetryProvider, TelemetryRequest,
};
use culprit_collector_host::fleet::enrollment::{
    self, CAPACITY_UNITS, CATALOG_PERIOD_SECONDS, QUERY_STEP_SECONDS, STANDARD_PERIOD_SECONDS,
    STATISTICS_PERIOD_SECONDS, SchedulingScope,
};
use culprit_collector_host::fleet::scheduler::{RESOURCE_GAP, minimum_collection_slot};
use culprit_core::LiveState;
use culprit_core::telemetry::NativeDataset;
use culprit_model::{
    AuthKind, ServerInfo,
    interactive::{ExplainMode, ResultSet},
    snapshot_options::SnapshotOptions,
};
use culprit_model::{
    error::Result,
    error_detail::CollectionStop,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
};
use culprit_mssql::capture_recipes::DECLARED;
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql::reads::{Cost, Repeats, Tried};
use culprit_native_collector::collector::analytical::test_support::QualificationFixture;
use culprit_native_collector::collector::analytical::test_support::QualificationFixtureCase;
use culprit_native_collector::collector::fleet::{FleetBackend, FleetJournal, FleetRunner};
use culprit_native_collector::collector::outbox::{NativeQualificationSource, Outbox};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_portable_roster::engine_ids;
use culprit_protocol::RecipePurpose;
use culprit_protocol::RecipeQualificationState;
use culprit_protocol::connection::ConnectionSpec;
use culprit_protocol::recipes::{RecipeSubject, WhenBusy};
use culprit_protocol::{
    CollectionBudget, CollectionSubject, CollectionTarget, FleetCollectionEvent, FleetSummary, MonitoringGapReason,
    NativeReadContext, SourcePartition, SourceShutdown, TelemetryStream,
    collector_fleet::{IntervalDiscoveryPage, IntervalDiscoveryRequest, MIN_ACTIVITY_POLL_SECONDS, MonitoringPolicy},
};
use culprit_provider_roster::ProviderDeclaration;
use std::sync::{
    Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::{cell::Cell, collections::BTreeSet};

#[cfg(feature = "mssql")]
mod day;
mod opens_by_itself;

/// The reads of a PostgreSQL database that the collector starts by itself in Standard, as their table declares them.
#[cfg(feature = "postgres")]
fn postgres_baselines() -> Vec<&'static str> {
    use culprit_protocol::{RecipePurpose, recipes::RecipeSubject};
    let of_a_database = culprit_postgres_knowledge::reads::READS.iter().filter(|read| {
        read.is_guarded() && read.purpose == RecipePurpose::Baseline && read.subjects.contains(&RecipeSubject::Database)
    });
    let mut reads: Vec<_> = of_a_database.map(|read| read.id).collect();
    reads.sort_unstable();
    assert!(reads.contains(&"postgres.activity"));
    reads
}

/// What the question about who blocks a PostgreSQL request may ask, with the setup of its session.
const BLOCKING_QUERIES: u32 = 27;

struct NativeState {
    context: Mutex<NativeReadContext>,
    factories: AtomicUsize,
    source_queries: AtomicUsize,
    uncertain_close: AtomicBool,
}
fn native_state(fixture: &QualificationFixture) -> Arc<NativeState> {
    let (observed_from, observed_until) = if let Some(header) = fixture.source.observation.snapshot() {
        (header.observed_from.clone(), header.observed_until.clone())
    } else {
        let header = fixture.source.observation.activity().unwrap();
        (header.observed_from.clone(), header.observed_until.clone())
    };
    Arc::new(NativeState {
        context: Mutex::new(NativeReadContext {
            target: fixture.scope.target.clone().into(),
            partition: fixture.scope.partition.clone(),
            database_writable: fixture.scope.database_writable,
            observed_from,
            observed_until,
        }),
        factories: AtomicUsize::new(0),
        source_queries: AtomicUsize::new(0),
        uncertain_close: AtomicBool::new(false),
    })
}
type OpenSource = dyn Fn(&CollectionRequest) -> Result<Box<TelemetrySource>> + Send + Sync;
struct NativeProvider {
    open: Arc<OpenSource>,
    native: Arc<NativeState>,
    when_busy: Mutex<WhenBusy>,
}
thread_local! {
    static WHEN_BUSY: Cell<WhenBusy> = const { Cell::new(WhenBusy::WaitsForRoom) };
}
/// Whether the read that a scripted server is asked for goes on if its load is too high.
pub(super) fn when_busy() -> WhenBusy {
    WHEN_BUSY.get()
}
impl NativeProvider {
    fn opened(&self, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        WHEN_BUSY.set(*self.when_busy.lock().unwrap());
        let source = (self.open)(request);
        WHEN_BUSY.set(WhenBusy::WaitsForRoom);
        source
    }
}
#[async_trait::async_trait]
impl TelemetryProvider for NativeProvider {
    async fn check_lost_read(
        &self,
        _: &culprit_protocol::lost_read::RecordedSessions,
    ) -> culprit_protocol::lost_read::ReadCheck {
        culprit_protocol::lost_read::ReadCheck::unknown(culprit_protocol::lost_read::EndUnknown::Unsupported)
    }
    fn next_read_when_busy(&self, when_busy: WhenBusy) {
        *self.when_busy.lock().unwrap() = when_busy;
    }
    fn telemetry_source(&self, input: TelemetryRequest<'_>) -> Result<Box<TelemetrySource>> {
        match input {
            TelemetryRequest::Ordinary(request) => self.opened(request),
            TelemetryRequest::Profiled { request, profile } => Ok(Box::new(ProfileRead {
                source: self.opened(request)?,
                profile: profile.clone(),
                native: self.native.clone(),
            })),
        }
    }
    /// No hour of query history has closed yet.
    async fn telemetry_intervals(
        &self,
        request: &IntervalDiscoveryRequest,
        _: Option<culprit_read::NativeProfileGuard>,
    ) -> Result<IntervalDiscoveryPage> {
        let context = self.native.context.lock().unwrap();
        let CollectionTarget::Database(database) = &context.target else { panic!("not a database") };
        Ok(IntervalDiscoveryPage {
            database: database.clone(),
            partition: SourcePartition::Target,
            source: "query_store".into(),
            observed_at: culprit_collector::clock::now().to_rfc3339(),
            metadata_from: Some(request.from.clone()),
            records: Some(true),
            intervals: vec![],
            next_cursor: None,
        })
    }
}
#[async_trait::async_trait]
impl crate::ScanSource for NativeProvider {
    fn engine(&self) -> culprit_model::Engine {
        culprit_portable_roster::builtin_roster().require(&(engine_ids::MSSQL)).unwrap()
    }
    fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
        culprit_protocol::SourceShutdown::Quiescent
    }
    async fn probe(&self) -> Result<ServerInfo> {
        panic!("no native probe")
    }
    async fn acquire(&self, _: &str, _: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
        panic!("no scan")
    }
}

impl ProviderReads for NativeProvider {}

#[async_trait::async_trait]
impl crate::QuerySession for NativeProvider {
    async fn explain(&self, _: &str, _: ExplainMode) -> Result<Plan> {
        panic!("no application execution")
    }
    async fn live(&self) -> Result<LiveState> {
        panic!("no parallel activity reader")
    }
    async fn run(&self, _: &str, _: usize) -> Result<ResultSet> {
        panic!("no ad-hoc query")
    }
}

#[async_trait::async_trait]
impl Provider for NativeProvider {
    fn as_telemetry(&self) -> Option<&dyn TelemetryProvider> {
        Some(self)
    }
}
struct ProfileRead {
    source: Box<TelemetrySource>,
    profile: SourceProfileAdmission,
    native: Arc<NativeState>,
}
impl ProfileRead {
    fn verify_owner(&self) -> Result<()> {
        if !self.profile.matches_native_context(&self.native.context.lock().unwrap()) {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(())
    }
}
#[async_trait::async_trait]
impl CaptureSource<BuiltinCaptureFiles> for ProfileRead {
    async fn describe(&mut self) -> Result<CollectionDescription> {
        self.verify_owner()?;
        self.native.source_queries.fetch_add(1, Ordering::SeqCst);
        self.source.describe().await
    }
    fn query_count(&self) -> u32 {
        self.source.query_count()
    }
    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        if self.source.query_count() == 0 {
            Some(ReadWorkMetrics {
                connection_work: None,
                native_session_work: None,
                active_tasks: 0,
                untracked_tasks: 0,
                measured_loads: Default::default(),
                templates: vec![],
            })
        } else {
            self.source.read_metrics()
        }
    }
    async fn read_page(&mut self, stream: TelemetryStream, cursor: Option<&str>) -> Result<CollectionRead> {
        self.native.source_queries.fetch_add(1, Ordering::SeqCst);
        self.source.read_page(stream, cursor).await
    }
    async fn finish(&mut self) -> Result<SourceCompletion> {
        self.verify_owner()?;
        self.source.finish().await
    }
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        None
    }
    async fn close(&mut self) -> SourceShutdown {
        let original = self.source.close().await;
        if self.native.uncertain_close.load(Ordering::SeqCst) { SourceShutdown::Unconfirmed } else { original }
    }
}
pub(super) fn activity_registration(fixture: &QualificationFixture) -> ProviderRegistration {
    registration(fixture, native_state(fixture), false)
}

/// The answer may depend on the database, on the read and on the time.
pub(super) fn scripted_registration(
    answer: impl Fn(&str, &CollectionRequest) -> Result<Box<TelemetrySource>> + Send + Sync + 'static,
) -> ProviderRegistration {
    let fixture = QualificationFixture::baseline_activity(QualificationFixtureCase::Approve);
    let policy = ProviderConstructionPolicy::DeferredNativeWork;
    ProviderRegistration::new(
        engine_ids::MSSQL,
        scripted_factory(&fixture, answer),
        policy,
        vec![fixture.recipe.clone()],
    )
    .unwrap()
    .with_builtin_safety(fixture.component, Arc::new(|_| Ok(false)))
    .unwrap()
}

fn scripted_factory(
    fixture: &QualificationFixture,
    answer: impl Fn(&str, &CollectionRequest) -> Result<Box<TelemetrySource>> + Send + Sync + 'static,
) -> crate::ProviderFactory {
    let (native, answer) = (native_state(fixture), Arc::new(answer));
    Arc::new(move |spec: &ConnectionSpec, _context| {
        let (database, answer) = (spec.database.clone().unwrap(), answer.clone());
        let open = Arc::new(move |request: &CollectionRequest| answer(&database, request));
        Ok(Box::new(NativeProvider { open, native: native.clone(), when_busy: Mutex::default() }) as Box<dyn Provider>)
    })
}

fn registration(
    fixture: &QualificationFixture,
    native: Arc<NativeState>,
    profile_intake: bool,
) -> ProviderRegistration {
    let ordinary = fixture.clone();
    let open: Arc<OpenSource> = Arc::new(move |request| {
        assert!(ordinary.source.matches_request(request).is_ok());
        Ok(ordinary.telemetry_source())
    });
    let calls = native.clone();
    let mut registration = ProviderRegistration::new(
        engine_ids::MSSQL,
        Arc::new(move |_, _context| {
            calls.factories.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(NativeProvider { open: open.clone(), native: calls.clone(), when_busy: Mutex::default() }))
        }),
        ProviderConstructionPolicy::DeferredNativeWork,
        vec![fixture.recipe.clone()],
    )
    .unwrap();
    registration = registration.with_builtin_safety(fixture.component.clone(), Arc::new(|_| Ok(false))).unwrap();
    let source = fixture.clone();
    let issuer = fixture.clone();
    registration = registration
        .with_native_qualification_issuer(
            Arc::new(move |_, request| {
                assert!(source.source.matches_request(request).is_ok());
                Ok(source.telemetry_source())
            }),
            Arc::new(move |evidence| issuer.assess(evidence)),
        )
        .unwrap();
    if profile_intake {
        registration = registration.with_profile_selectors(vec![fixture.recipe.selector.clone()]).unwrap();
    }
    registration
}
fn setup(
    root: &Path,
    fixture: &QualificationFixture,
    profile_intake: bool,
) -> (CollectorConfig, CollectorRuntime, Workspace, Arc<NativeState>) {
    let mut config = config(root);
    config.inventory.targets[0].schedules.clear();
    config.source_credentials.clear();
    config.monitoring = MonitoringPolicy::Standard { budget: Some(fixture.request().budget) };
    let native = native_state(fixture);
    let runtime = CollectorRuntime::empty(std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(engine_ids::MSSQL, registration(fixture, native.clone(), profile_intake))
        .unwrap();
    let workspace = runtime.host(&config.workspace);
    let mut stored = workspace.store.get("fixture").unwrap();
    stored.auth = AuthKind::PASSWORD;
    stored.password_env = Some("PATH".into());
    workspace.store.put("fixture", stored).unwrap();
    config.validate().unwrap();
    (config, runtime, workspace, native)
}
async fn qualify(workspace: &Workspace, outbox: &mut Outbox, fixture: &QualificationFixture, name: &str) {
    let summary = workspace
        .qualify_recipe(
            &workspace.connections().select(name).unwrap(),
            &fixture.recipe.id,
            fixture.request(),
            outbox,
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(summary.state, RecipeQualificationState::Installed);
    assert!(fixture.closed());
}
async fn run_one(
    config: &CollectorConfig,
    workspace: &Workspace,
    plan: &Enrollment,
    outbox: &mut Outbox,
    journal: &Path,
    cancellation: &CancellationToken,
) -> (FleetSummary, Vec<FleetCollectionEvent>) {
    let inventory = plan.inventory.as_ref().unwrap();
    let journal = FleetJournal::open(journal, inventory, &config.shard).await.unwrap();
    let backend = plan.backend(workspace);
    let mut runner = FleetRunner::new(&backend, inventory, &config.shard, &journal, outbox).unwrap();
    let mut events = vec![];
    let result = runner
        .run(cancellation, Some(1), |event| {
            events.push(event.clone());
            Ok(())
        })
        .await
        .unwrap();
    (result, events)
}

#[tokio::test]
async fn standard_configuration_enrolls_a_trusted_baseline_and_uses_the_actual_fleet_factory_and_outbox_without_an_incident()
 {
    let root = tempfile::tempdir().unwrap();
    let fixture = QualificationFixture::baseline(QualificationFixtureCase::Approve);
    let (config, _, workspace, native) = setup(root.path(), &fixture, true);
    let mut outbox =
        Outbox::create(crate::capture_fixture_roster(), &root.path().join("outbox"), Default::default()).unwrap();
    qualify(&workspace, &mut outbox, &fixture, "fixture").await;
    let plan = Enrollment::resolve(&workspace, &config).unwrap();
    assert_eq!(plan.summary.assigned_targets, 1);
    assert_eq!(plan.summary.automatic.len(), 1);
    assert!(plan.summary.gaps.is_empty());
    assert_eq!(native.factories.load(Ordering::SeqCst), 0);
    let (summary, events) =
        run_one(&config, &workspace, &plan, &mut outbox, &root.path().join("fleet"), &CancellationToken::new()).await;
    assert_eq!((summary.complete, summary.incomplete), (1, 0));
    assert_eq!(native.factories.load(Ordering::SeqCst), 1);
    assert_eq!(native.source_queries.load(Ordering::SeqCst), 2);
    let capture = events[0].capture.as_ref().unwrap();
    let attempt = outbox.attempt_receipt(capture, None).await.unwrap();
    let original = outbox
        .delivery()
        .completed_snapshot_for_connection(
            "fixture",
            &attempt,
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::QueryCompilation)),
            Default::default(),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(original.records().len(), 1);
    assert_eq!(original.source(), &fixture.source);
    assert!(fixture.closed());
    assert!(outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().is_none());
    assert!(!workspace.collection_admission_status().await.unwrap().source_quiescence_required);
}

#[tokio::test]
async fn unqualified_and_missing_native_profile_intake_are_explicit_gaps_without_any_factory_work() {
    for intake in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let fixture = QualificationFixture::baseline(QualificationFixtureCase::Approve);
        let (config, _, workspace, native) = setup(root.path(), &fixture, intake);
        let plan = Enrollment::resolve(&workspace, &config).unwrap();
        assert!(plan.inventory.is_none());
        assert_eq!(plan.summary.gaps.len(), 1);
        assert_eq!(
            plan.summary.gaps[0].reason,
            if intake { MonitoringGapReason::Unqualified } else { MonitoringGapReason::AdmissionUnsupported }
        );
        let mut outbox =
            Outbox::create(crate::capture_fixture_roster(), &root.path().join("outbox"), Default::default()).unwrap();
        qualify(&workspace, &mut outbox, &fixture, "fixture").await;
        let plan = Enrollment::resolve(&workspace, &config).unwrap();
        if intake {
            assert!(plan.inventory.is_some());
            assert!(plan.summary.gaps.is_empty());
        } else {
            assert!(plan.inventory.is_none());
            assert_eq!(plan.summary.gaps[0].reason, MonitoringGapReason::AdmissionUnsupported);
        }
        assert_eq!(native.factories.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn a_measured_catalog_copy_without_the_original_issued_binding_cannot_enroll_another_connection() {
    let root = tempfile::tempdir().unwrap();
    let fixture = QualificationFixture::baseline(QualificationFixtureCase::Approve);
    let (mut config, _runtime, workspace, native) = setup(root.path(), &fixture, true);
    let mut outbox =
        Outbox::create(crate::capture_fixture_roster(), &root.path().join("outbox"), Default::default()).unwrap();
    qualify(&workspace, &mut outbox, &fixture, "fixture").await;
    let mut copied = fixture.clone();
    copied.recipe = workspace.connections().telemetry_recipes("fixture").unwrap().remove(0);
    let other_root = tempfile::tempdir().unwrap();
    config.workspace = other_root.path().join("workspace");
    let other = Workspace::open_in(&config.workspace, Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(engine_ids::MSSQL, registration(&copied, native.clone(), true))
        .unwrap();
    other
        .connections()
        .add(NewConnection {
            name: "fixture".into(),
            input: "mssql://reader@fixture.invalid/sample".into(),
            auth: Some(AuthKind::PASSWORD),
            password_env: Some("PATH".into()),
            ..Default::default()
        })
        .unwrap();
    let plan = Enrollment::resolve(&other, &config).unwrap();
    assert!(plan.inventory.is_none());
    assert_eq!(plan.summary.gaps[0].reason, MonitoringGapReason::MissingApproval);
    assert_eq!(native.factories.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn standard_enrollment_preserves_explicit_schedules_and_computes_a_feasible_shared_resource_period() {
    let root = tempfile::tempdir().unwrap();
    let fixture = QualificationFixture::baseline(QualificationFixtureCase::Approve);
    let (mut config, _, workspace, _) = setup(root.path(), &fixture, true);
    let mut outbox =
        Outbox::create(crate::capture_fixture_roster(), &root.path().join("outbox"), Default::default()).unwrap();
    qualify(&workspace, &mut outbox, &fixture, "fixture").await;
    let explicit = FleetSchedule {
        id: "explicit-settings".into(),
        every_seconds: 3_600,
        jitter_seconds: 0,
        collection: ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings },
        budget: CollectionBudget::default(),
    };
    config.inventory.targets[0].schedules.push(explicit.clone());
    let plan = Enrollment::resolve(&workspace, &config).unwrap();
    assert_eq!(plan.summary.explicit_schedules, 1);
    assert_eq!(plan.summary.automatic.len(), 1);
    let schedules = &plan.inventory.as_ref().unwrap().targets[0].schedules;
    assert_eq!(serde_json::to_value(&schedules[0]).unwrap(), serde_json::to_value(explicit).unwrap());
    assert!(plan.summary.automatic[0].every_seconds >= STANDARD_PERIOD_SECONDS);
    config.inventory.targets[0].schedules[0].every_seconds = MIN_ACTIVITY_POLL_SECONDS;
    let impossible = Enrollment::resolve(&workspace, &config).unwrap();
    assert!(impossible.summary.automatic.is_empty());
    assert_eq!(impossible.summary.gaps[0].reason, MonitoringGapReason::InfeasibleCadence);
    assert_eq!(impossible.inventory.unwrap().targets[0].schedules.len(), 1);
}

#[tokio::test]
async fn the_same_proved_native_member_cannot_spend_independent_configured_admission_groups() {
    let root = tempfile::tempdir().unwrap();
    let fixture = QualificationFixture::baseline(QualificationFixtureCase::Approve);
    let (mut config, _, workspace, native) = setup(root.path(), &fixture, true);
    workspace
        .connections()
        .add(NewConnection {
            name: "peer".into(),
            input: "mssql://reader@fixture.invalid/sample".into(),
            auth: Some(AuthKind::PASSWORD),
            password_env: Some("PATH".into()),
            ..Default::default()
        })
        .unwrap();
    let mut outbox =
        Outbox::create(crate::capture_fixture_roster(), &root.path().join("outbox"), Default::default()).unwrap();
    qualify(&workspace, &mut outbox, &fixture, "fixture").await;
    qualify(&workspace, &mut outbox, &fixture, "peer").await;
    let mut peer = config.inventory.targets[0].clone();
    peer.id = "peer".into();
    peer.connection = "peer".into();
    peer.admission_group = "a-second-label-for-the-same-native-member".into();
    config.inventory.targets.push(peer);
    let plan = Enrollment::resolve(&workspace, &config).unwrap();
    assert!(plan.inventory.is_none());
    assert_eq!(plan.summary.gaps.len(), 2);
    assert!(plan.summary.gaps.iter().all(|gap| gap.reason == MonitoringGapReason::SharedAdmissionConflict));
    assert_eq!(native.factories.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn revoked_or_retired_original_approval_cannot_dispatch_an_enrolled_profile() {
    let root = tempfile::tempdir().unwrap();
    let fixture = QualificationFixture::baseline(QualificationFixtureCase::Approve);
    let (config, _, workspace, native) = setup(root.path(), &fixture, true);
    let mut outbox =
        Outbox::create(crate::capture_fixture_roster(), &root.path().join("outbox"), Default::default()).unwrap();
    qualify(&workspace, &mut outbox, &fixture, "fixture").await;
    let plan = Enrollment::resolve(&workspace, &config).unwrap();
    workspace.revoke_recipe_qualification("fixture", &fixture.recipe.id, &outbox.delivery()).await.unwrap();
    let (summary, events) =
        run_one(&config, &workspace, &plan, &mut outbox, &root.path().join("fleet"), &CancellationToken::new()).await;
    assert_eq!(summary.incomplete, 1);
    assert!(events[0].capture.is_none());
    assert_eq!(native.factories.load(Ordering::SeqCst), 0);
    assert_eq!(native.source_queries.load(Ordering::SeqCst), 0);
    assert!(!workspace.collection_admission_status().await.unwrap().source_quiescence_required);
}

#[tokio::test]
async fn native_unknown_role_and_changed_process_refuse_before_source_queries_and_still_close_the_original_reader() {
    for role in [true, false] {
        let root = tempfile::tempdir().unwrap();
        let fixture = QualificationFixture::baseline(QualificationFixtureCase::Approve);
        let (config, _, workspace, native) = setup(root.path(), &fixture, true);
        let mut outbox =
            Outbox::create(crate::capture_fixture_roster(), &root.path().join("outbox"), Default::default()).unwrap();
        qualify(&workspace, &mut outbox, &fixture, "fixture").await;
        let plan = Enrollment::resolve(&workspace, &config).unwrap();
        if role {
            native.context.lock().unwrap().database_writable = None;
        } else {
            let mut context = native.context.lock().unwrap();
            let SourcePartition::InstanceLocal { epoch, .. } = &mut context.partition else { panic!() };
            *epoch = Some("restarted-native-process".into());
        }
        let (summary, _) =
            run_one(&config, &workspace, &plan, &mut outbox, &root.path().join("fleet"), &CancellationToken::new())
                .await;
        assert_eq!(summary.incomplete, 1);
        assert_eq!(native.source_queries.load(Ordering::SeqCst), 0);
        assert!(fixture.closed());
        assert!(!workspace.collection_admission_status().await.unwrap().source_quiescence_required);
    }
}

#[tokio::test]
async fn unconfirmed_profile_shutdown_fences_future_work_and_cancelled_start_opens_nothing() {
    let root = tempfile::tempdir().unwrap();
    let fixture = QualificationFixture::baseline(QualificationFixtureCase::Approve);
    let (config, _, workspace, native) = setup(root.path(), &fixture, true);
    let mut outbox =
        Outbox::create(crate::capture_fixture_roster(), &root.path().join("outbox"), Default::default()).unwrap();
    qualify(&workspace, &mut outbox, &fixture, "fixture").await;
    let plan = Enrollment::resolve(&workspace, &config).unwrap();
    let cancellation = CancellationToken::new();
    cancellation.cancel();
    let (summary, _) =
        run_one(&config, &workspace, &plan, &mut outbox, &root.path().join("cancelled-fleet"), &cancellation).await;
    assert_eq!(summary.attempts, 0);
    assert_eq!(native.factories.load(Ordering::SeqCst), 0);
    native.uncertain_close.store(true, Ordering::SeqCst);
    let backend = plan.backend(&workspace);
    let inventory = plan.inventory.as_ref().unwrap();
    let journal = FleetJournal::open(&root.path().join("uncertain-fleet"), inventory, &config.shard).await.unwrap();
    let mut runner = FleetRunner::new(&backend, inventory, &config.shard, &journal, &mut outbox).unwrap();
    let error = runner.run(&CancellationToken::new(), Some(1), |_| Ok(())).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
    assert!(workspace.collection_admission_status().await.unwrap().source_quiescence_required);
}

#[tokio::test]
async fn enrollment_summary_contains_only_its_curated_logical_fields_and_explicit_mode_keeps_the_existing_inventory() {
    let root = tempfile::tempdir().unwrap();
    let fixture = QualificationFixture::baseline(QualificationFixtureCase::Approve);
    let (mut config, _, workspace, _) = setup(root.path(), &fixture, true);
    let plan = Enrollment::resolve(&workspace, &config).unwrap();
    let value = serde_json::to_value(&plan.summary).unwrap();
    let keys = value.as_object().unwrap().keys().map(String::as_str).collect::<BTreeSet<_>>();
    assert_eq!(keys, BTreeSet::from(["assigned_targets", "explicit_schedules", "automatic", "gaps", "omitted_gaps"]));
    for gap in value["gaps"].as_array().unwrap() {
        assert_eq!(
            gap.as_object().unwrap().keys().map(String::as_str).collect::<BTreeSet<_>>(),
            BTreeSet::from(["target", "recipe_id", "reason"])
        );
    }
    config.monitoring = MonitoringPolicy::Explicit;
    assert!(config.validate().is_err());
    config.inventory.targets[0].schedules.push(FleetSchedule {
        id: "manual".into(),
        every_seconds: 300,
        jitter_seconds: 0,
        collection: ScheduledCollection::Snapshot {
            dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::QueryCompilation)),
        },
        budget: fixture.request().budget,
    });
    let explicit = Enrollment::resolve(&workspace, &config).unwrap();
    assert!(explicit.summary.gaps.is_empty());
    assert!(explicit.summary.automatic.is_empty());
    assert_eq!(
        serde_json::to_value(explicit.inventory.unwrap()).unwrap(),
        serde_json::to_value(&config.inventory).unwrap()
    );
}

#[tokio::test]
async fn revocation_between_source_calls_withholds_new_work_but_keeps_the_original_close_owner() {
    let root = tempfile::tempdir().unwrap();
    let fixture = QualificationFixture::baseline(QualificationFixtureCase::Approve);
    let (config, _, workspace, native) = setup(root.path(), &fixture, true);
    let mut outbox =
        Outbox::create(crate::capture_fixture_roster(), &root.path().join("outbox"), Default::default()).unwrap();
    qualify(&workspace, &mut outbox, &fixture, "fixture").await;
    let plan = Enrollment::resolve(&workspace, &config).unwrap();
    let profile = plan.profiles.values().next().unwrap();
    let request = fixture.request();
    let registration = workspace
        .connections()
        .profile_registration_in("fixture", &request, profile, &culprit_portable_roster::builtin_roster())
        .unwrap();
    let reads = fixture.clone();
    let open: Arc<OpenSource> = Arc::new(move |_| Ok(reads.telemetry_source()));
    let provider = NativeProvider { open, native: native.clone(), when_busy: Mutex::default() };
    let mut source = registration.profile_source(&provider, &request, profile).unwrap();
    source.describe().await.unwrap();
    assert_eq!(native.source_queries.load(Ordering::SeqCst), 1);
    workspace.revoke_recipe_qualification("fixture", &fixture.recipe.id, &outbox.delivery()).await.unwrap();
    assert!(!profile.approval_is_active());
    assert_eq!(
        CollectionStop::from_error(&source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap_err()),
        CollectionStop::SourceChanged
    );
    assert_eq!(CollectionStop::from_error(&source.finish().await.unwrap_err()), CollectionStop::SourceChanged);
    assert_eq!(native.source_queries.load(Ordering::SeqCst), 1);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert!(fixture.closed());
}

#[tokio::test]
async fn caller_created_liveness_cannot_resurrect_an_approval_after_its_original_owner_retires_it() {
    let root = tempfile::tempdir().unwrap();
    let fixture = QualificationFixture::baseline(QualificationFixtureCase::Approve);
    let (config, _, workspace, native) = setup(root.path(), &fixture, true);
    let mut outbox =
        Outbox::create(crate::capture_fixture_roster(), &root.path().join("outbox"), Default::default()).unwrap();
    qualify(&workspace, &mut outbox, &fixture, "fixture").await;
    let plan = Enrollment::resolve(&workspace, &config).unwrap();
    let original = plan.profiles.values().next().unwrap();
    let counterfeit = SourceProfileAdmission::new(
        original.route_revision().into(),
        original.qualification().unwrap().clone(),
        fixture.request().budget,
        || true,
    )
    .unwrap();
    workspace.revoke_recipe_qualification("fixture", &fixture.recipe.id, &outbox.delivery()).await.unwrap();
    assert!(counterfeit.approval_is_active());
    assert!(workspace.connections().bound_profile("fixture", &fixture.request(), &counterfeit).is_err());
    assert_eq!(native.factories.load(Ordering::SeqCst), 0);
    assert_eq!(native.source_queries.load(Ordering::SeqCst), 0);
}

#[test]
fn standard_native_intake_cannot_be_declared_for_an_eager_or_unverified_factory_or_an_unregistered_selector() {
    let fixture = QualificationFixture::baseline(QualificationFixtureCase::Approve);
    let unverified = ProviderRegistration::new(
        engine_ids::MSSQL,
        Arc::new(|_, _| panic!("metadata validation must not invoke factory")),
        ProviderConstructionPolicy::Unverified,
        vec![fixture.recipe.clone()],
    )
    .unwrap();
    assert!(unverified.with_profile_selectors(vec![fixture.recipe.selector.clone()]).is_err());
    let native = native_state(&fixture);
    let declared = registration(&fixture, native.clone(), false);
    assert!(declared.with_profile_selectors(vec![RecipeSelector::Collection(TelemetryCollection::Activity)]).is_err());
    assert_eq!(native.factories.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_genuine_activity_collection_can_be_issued_restored_and_enrolled_without_a_snapshot_surrogate() {
    let root = tempfile::tempdir().unwrap();
    let fixture = QualificationFixture::baseline_activity(QualificationFixtureCase::Approve);
    let (config, runtime, workspace, native) = setup(root.path(), &fixture, true);
    let path = root.path().join("outbox");
    let mut outbox = Outbox::create(crate::capture_fixture_roster(), &path, Default::default()).unwrap();
    qualify(&workspace, &mut outbox, &fixture, "fixture").await;
    let bindings =
        outbox.delivery().issued_qualifications(Default::default(), &CancellationToken::new()).await.unwrap();
    assert_eq!(bindings.bindings[0].collection(), TelemetryCollection::Activity);
    assert_eq!(bindings.bindings[0].receipt().purpose, RecipePurpose::Baseline);
    let restored = runtime.host(&config.workspace);
    restored.restore_qualifications(&outbox.delivery(), Default::default(), &CancellationToken::new()).await.unwrap();
    let plan = Enrollment::resolve(&restored, &config).unwrap();
    assert!(plan.summary.gaps.is_empty());
    assert!(matches!(
        plan.inventory.as_ref().unwrap().targets[0].schedules[0].collection,
        ScheduledCollection::Activity { .. }
    ));
    let (summary, events) =
        run_one(&config, &restored, &plan, &mut outbox, &root.path().join("fleet"), &CancellationToken::new()).await;
    assert_eq!((summary.complete, summary.incomplete), (1, 0));
    let attempt = outbox.attempt_receipt(events[0].capture.as_ref().unwrap(), None).await.unwrap();
    let original = outbox
        .delivery()
        .completed_qualification_for_connection(
            "fixture",
            &attempt,
            TelemetryCollection::Activity,
            Default::default(),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(original.source().observation.activity().is_some());
    assert!(original.source().observation.snapshot().is_none());
    assert_eq!(original.records().len(), fixture.source.observation.activity().unwrap().observations as usize);
    assert_eq!(native.source_queries.load(Ordering::SeqCst), 2);
    assert!(fixture.closed());
}

#[cfg(feature = "postgres")]
fn builtin_pg_workspace(root: &Path) -> (CollectorConfig, Workspace, Arc<AtomicUsize>) {
    let mut config = config(root);
    config.inventory.targets[0].schedules.clear();
    config.source_credentials.clear();
    config.monitoring = MonitoringPolicy::default();
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let declared = culprit_provider_roster::postgres::declaration();
    let approved = declared.builtin_safety.unwrap();
    let registration = ProviderRegistration::new(
        engine_ids::POSTGRES,
        Arc::new(move |_, _| {
            count.fetch_add(1, Ordering::SeqCst);
            panic!("metadata-only enrollment cannot open a provider")
        }),
        ProviderConstructionPolicy::DeferredNativeWork,
        declared.recipes,
    )
    .unwrap()
    .with_builtin_safety(approved.component, approved.verifier)
    .unwrap()
    .with_profile_selectors(vec![RecipeSelector::Collection(TelemetryCollection::Activity)])
    .unwrap();
    let runtime = CollectorRuntime::empty(std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(engine_ids::POSTGRES, registration)
        .unwrap();
    let workspace = runtime.host(&config.workspace);
    let mut stored = workspace.store.get("fixture").unwrap();
    stored.engine = engine_ids::POSTGRES;
    stored.auth = AuthKind::NONE;
    workspace.store.put("fixture", stored).unwrap();
    (config, workspace, calls)
}

#[cfg(feature = "postgres")]
#[test]
fn standard_builtin_pg_enrollment_needs_no_operator_receipt_and_never_constructs_a_provider() {
    let root = tempfile::tempdir().unwrap();
    let (config, workspace, calls) = builtin_pg_workspace(root.path());
    let original = Enrollment::resolve(&workspace, &config).unwrap();
    for explicit_standard in [false, true] {
        let mut compact = serde_json::to_value(&config).unwrap();
        if explicit_standard {
            compact["monitoring"] = serde_json::json!({"kind":"standard"});
        } else {
            compact.as_object_mut().unwrap().remove("monitoring");
        }
        compact["inventory"]["targets"][0].as_object_mut().unwrap().remove("schedules");
        let path = root.path().join("collector-compact.json");
        std::fs::write(&path, serde_json::to_vec(&compact).unwrap()).unwrap();
        let parsed = CollectorConfig::from_file(&path).unwrap();
        let plan = Enrollment::resolve(&workspace, &parsed).unwrap();
        assert_eq!(serde_json::to_value(&plan.inventory).unwrap(), serde_json::to_value(&original.inventory).unwrap());
        assert_eq!(serde_json::to_value(&plan.summary).unwrap(), serde_json::to_value(&original.summary).unwrap());
        assert!(!parsed.state.exists());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(plan.summary.automatic.len(), 1);
        assert_eq!(plan.summary.automatic[0].recipe_id, "postgres.activity");
        assert!(plan.summary.gaps.iter().all(|gap| gap.recipe_id.as_deref() != Some("postgres.activity")));
        assert!(
            plan.profiles
                .values()
                .all(|profile| profile.qualification().is_none() && profile.builtin_policy().is_some())
        );
    }
}

#[cfg(feature = "postgres")]
#[test]
fn automatic_activity_preserves_its_eight_queries_and_the_exact_distinct_followup_caller_ceiling() {
    for queries in [64, 25, 8, 2] {
        let root = tempfile::tempdir().unwrap();
        let (mut config, workspace, calls) = builtin_pg_workspace(root.path());
        let caller = CollectionBudget {
            max_queries: queries,
            page_rows: 100,
            max_snapshot_rows: 100,
            statement_timeout_ms: 900,
            total_timeout_ms: 4_000,
            ..CollectionBudget::default()
        };
        let mut compact = serde_json::to_value(&config).unwrap();
        compact["monitoring"] = serde_json::json!({"kind":"standard","budget":caller});
        compact["inventory"]["targets"][0].as_object_mut().unwrap().remove("schedules");
        config = serde_json::from_value(compact).unwrap();
        let plan = Enrollment::resolve(&workspace, &config).unwrap();
        let inventory = plan.inventory.as_ref().unwrap();
        let target = &inventory.targets[0];
        let baseline = &target.schedules[0];
        assert_eq!(baseline.budget.max_queries, queries.min(8));
        assert_eq!(baseline.budget.statement_timeout_ms, 900);
        assert_eq!(baseline.budget.total_timeout_ms, 4_000);
        let backend = plan.backend(&workspace);
        let retained = backend
            .investigation_budget("fixture", &CollectionSubject::Database, TelemetryCollection::Activity)
            .unwrap()
            .unwrap();
        assert_eq!(retained, caller, "capture the caller choice once, including all independent dimensions");
        let blocking = workspace
            .connections()
            .telemetry_recipes("fixture")
            .unwrap()
            .into_iter()
            .find(|recipe| recipe.selector == RecipeSelector::Focused(FocusedRecipeKind::Blocking))
            .unwrap();
        assert_eq!(blocking.budget.max_queries, BLOCKING_QUERIES);
        assert_eq!(blocking.budget.intersection(&retained).max_queries, queries.min(BLOCKING_QUERIES));
        assert_eq!(blocking.budget.intersection(&retained).statement_timeout_ms, 900);
        assert!(
            backend
                .investigation_budget("foreign", &CollectionSubject::Database, TelemetryCollection::Activity)
                .unwrap()
                .is_none()
        );
        assert!(
            backend
                .investigation_budget(
                    "fixture",
                    &CollectionSubject::Database,
                    TelemetryCollection::Snapshot(SnapshotDataset::Operational)
                )
                .unwrap()
                .is_none()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        config.monitoring = MonitoringPolicy::Explicit;
        config.inventory.targets[0].schedules = target.schedules.clone();
        let explicit = Enrollment::resolve(&workspace, &config).unwrap();
        assert!(
            explicit
                .backend(&workspace)
                .investigation_budget("fixture", &CollectionSubject::Database, TelemetryCollection::Activity)
                .unwrap()
                .is_none(),
            "an explicit schedule keeps its own existing caller limits"
        );
    }
}

/// What SQL Server's adapter declares.
#[cfg(feature = "mssql")]
fn declared_today() -> ProviderDeclaration {
    culprit_provider_roster::mssql::declaration()
}

/// A read of standard monitoring that nobody measured yet waits for its approval, and no connection sends it.
#[cfg(feature = "mssql")]
fn is_standard(recipe: &&RecipeDescriptor) -> bool {
    recipe.is_scheduled_for(&CollectionSubject::Database) && recipe.is_approved_baseline()
}

#[cfg(feature = "mssql")]
fn in_standard_monitoring(declaration: &ProviderDeclaration) -> Vec<String> {
    declaration.recipes.iter().filter(is_standard).map(|recipe| recipe.id.to_string()).collect()
}

/// The same with one more read in standard monitoring, which so far only a question asks for. A test that counts the reads
/// or has a list of them fails here, and not for whoever adds the next one.
#[cfg(feature = "mssql")]
fn declared_with_one_more() -> ProviderDeclaration {
    let mut declaration = declared_today();
    let safety = declaration.builtin_safety.as_mut().unwrap();
    let limits = declaration.recipes.iter().filter(is_standard).map(|recipe| recipe.budget.total_timeout_ms);
    let longest = limits.max().unwrap();
    // Any read that standard monitoring doesn't have yet. One that may take longer than those would slow down the polls.
    let is_asked = |recipe: &&mut RecipeDescriptor| {
        recipe.purpose == RecipePurpose::Investigation
            && recipe.budget.total_timeout_ms <= longest
            && recipe.subjects.contains(&RecipeSubject::Database)
            && matches!(recipe.selector, RecipeSelector::Collection(_))
    };
    let read = declaration.recipes.iter_mut().find(is_asked).unwrap();
    read.purpose = RecipePurpose::Baseline;
    let (id, component, sql) = ("one-more".into(), safety.component.clone(), culprit_model::plan::digest(b"one more"));
    read.admission = RecipeAdmission::builtin(Some(BuiltinRecipeSafety::for_recipe(read, id, 1, component, sql)));
    let recipes = declaration.recipes.clone();
    safety.verifier = Arc::new(move |policy| Ok(policy.is_registered_in(&recipes)));
    declaration
}

#[cfg(feature = "mssql")]
fn builtin_mssql_workspace(
    root: &Path,
    declaration: ProviderDeclaration,
) -> (CollectorConfig, Workspace, Arc<AtomicUsize>) {
    let mut config = config(root);
    config.inventory.targets[0].schedules.clear();
    config.source_credentials.clear();
    config.monitoring = MonitoringPolicy::default();
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let registration = ProviderRegistration::declared_with(
        declaration,
        Arc::new(move |_, _| {
            count.fetch_add(1, Ordering::SeqCst);
            panic!("metadata-only enrollment cannot open a provider")
        }),
    )
    .unwrap();
    let runtime = CollectorRuntime::empty(std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(engine_ids::MSSQL, registration)
        .unwrap();
    let workspace = runtime.host(&config.workspace);
    let mut stored = workspace.store.get("fixture").unwrap();
    stored.engine = engine_ids::MSSQL;
    stored.auth = AuthKind::PASSWORD;
    stored.password_env = Some("PATH".into());
    workspace.store.put("fixture", stored).unwrap();
    (config, workspace, calls)
}

#[cfg(feature = "mssql")]
#[test]
fn standard_builtin_mssql_enrollment_needs_no_operator_receipt_and_never_constructs_a_provider() {
    enrolls_without_a_receipt(declared_today());
    enrolls_without_a_receipt(declared_with_one_more());
}

#[cfg(feature = "mssql")]
fn enrolls_without_a_receipt(declaration: ProviderDeclaration) {
    let today = in_standard_monitoring(&declared_today());
    let mut joined = in_standard_monitoring(&declaration);
    joined.retain(|id| !today.contains(id));
    let root = tempfile::tempdir().unwrap();
    let (mut config, workspace, calls) = builtin_mssql_workspace(root.path(), declaration);
    let plan = Enrollment::resolve(&workspace, &config).unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let mut enrolled: Vec<&str> = plan.summary.automatic.iter().map(|entry| entry.recipe_id.as_str()).collect();
    enrolled.sort_unstable();
    let mut expected = vec![
        "mssql.activity",
        "mssql.check-constraints",
        "mssql.cleanup",
        "mssql.columns",
        "mssql.database-native-failures",
        "mssql.deadlock-history",
        "mssql.foreign-keys",
        "mssql.indexes",
        "mssql.objects",
        "mssql.operational",
        "mssql.partitions",
        "mssql.query-history",
        "mssql.replication",
        "mssql.resource-history",
        "mssql.settings",
        "mssql.statistics",
        "mssql.tables",
        "mssql.triggers",
    ];
    // A read says itself whether a new connection reads it, and how often. The ones above go as often as on every engine.
    let declared = DECLARED.iter().filter(|read| read.subjects.contains(&RecipeSubject::Database));
    let declared: Vec<_> = declared.map(Tried::of).collect();
    for read in declared.iter().filter(|read| read.repeats != Repeats::AsForEveryEngine) {
        assert!(!expected.contains(&read.id), "{} says itself how often, take it out of this list", read.id);
    }
    let period =
        |id: &str| plan.summary.automatic.iter().find(|entry| entry.recipe_id == id).map(|entry| entry.every_seconds);
    // How often every engine reads these.
    for id in &expected {
        let seconds = match *id {
            "mssql.activity" | "mssql.deadlock-history" => MIN_ACTIVITY_POLL_SECONDS,
            "mssql.query-history" => QUERY_STEP_SECONDS,
            "mssql.statistics" => STATISTICS_PERIOD_SECONDS,
            "mssql.check-constraints"
            | "mssql.columns"
            | "mssql.foreign-keys"
            | "mssql.indexes"
            | "mssql.objects"
            | "mssql.partitions"
            | "mssql.tables"
            | "mssql.triggers" => CATALOG_PERIOD_SECONDS,
            _ => STANDARD_PERIOD_SECONDS,
        };
        assert_eq!(period(id), Some(seconds), "{id}");
    }
    for read in declared {
        match read.repeats {
            Repeats::EverySeconds(_) if matches!(read.cost, Cost::Unmeasured(_)) => {
                assert_eq!(period(read.id), None, "{} waits for its approval", read.id);
            }
            Repeats::EverySeconds(seconds) => {
                expected.push(read.id);
                assert_eq!(period(read.id), Some(seconds), "{}", read.id);
            }
            Repeats::AsForEveryEngine => assert!(expected.contains(&read.id), "{} has no period above", read.id),
            Repeats::WhenAsked => {}
        }
    }
    expected.extend(joined.iter().map(String::as_str));
    expected.sort_unstable();
    assert_eq!(enrolled, expected);
    assert!(
        plan.profiles.values().all(|profile| profile.qualification().is_none() && profile.builtin_policy().is_some())
    );
    let backend = plan.backend(&workspace);
    assert!(
        backend
            .investigation_budget("fixture", &CollectionSubject::Database, TelemetryCollection::Activity)
            .unwrap()
            .is_some()
    );

    let mut shared_target = config.inventory.targets[0].clone();
    shared_target.id = "fixture-instance".into();
    shared_target.subject = CollectionSubject::Shared {
        resource: SharedResourceIdentity {
            engine: engine_ids::MSSQL,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("sql-host").qualified("kind", "sql-server-network-machine"),
            native: NativeIdentity::new("sql-host\\PROD").qualified("kind", "sql-server-instance"),
        },
    };
    config.inventory.targets.push(shared_target);
    let with_instance = Enrollment::resolve(&workspace, &config).unwrap();
    let shared = |id: &str| {
        let found = with_instance.summary.automatic.iter().find(|entry| entry.recipe_id == id);
        found.map(|entry| entry.every_seconds)
    };
    assert_eq!(shared("mssql.system-health-deadlocks"), Some(MIN_ACTIVITY_POLL_SECONDS));
    assert_eq!(shared("mssql.instance-activity"), Some(MIN_ACTIVITY_POLL_SECONDS));
    for id in [
        "mssql.agent-jobs",
        "mssql.instance-wait-counters",
        "mssql.memory-failures",
        "mssql.native-failures",
        "mssql.shared-operational",
    ] {
        assert_eq!(shared(id), Some(STANDARD_PERIOD_SECONDS), "{id}");
    }
    let mut instance_enrolled: Vec<&str> = with_instance
        .summary
        .automatic
        .iter()
        .filter(|entry| entry.target == "fixture-instance")
        .map(|entry| entry.recipe_id.as_str())
        .collect();
    instance_enrolled.sort_unstable();
    assert_eq!(
        instance_enrolled,
        [
            "mssql.agent-jobs",
            "mssql.instance-activity",
            "mssql.instance-wait-counters",
            "mssql.memory-failures",
            "mssql.native-failures",
            "mssql.shared-operational",
            "mssql.system-health-deadlocks",
        ]
    );
    // The recipe says how late its events can be, so each poll covers that time once more.
    let covered_twice = |target: &str| {
        let targets = &with_instance.inventory.as_ref().unwrap().targets;
        let schedules = targets.iter().filter(|it| it.id == target).flat_map(|it| &it.schedules);
        let seconds = schedules.filter_map(|schedule| match schedule.collection {
            ScheduledCollection::DeadlockHistory { overlap_seconds, .. } => Some(overlap_seconds),
            _ => None,
        });
        seconds.collect::<Vec<_>>()
    };
    assert_eq!(covered_twice("fixture-instance"), [180]);
    assert_eq!(covered_twice(&config.inventory.targets[0].id), [0]);

    let mut pool = config.inventory.targets[0].clone();
    pool.id = "fixture-pool".into();
    pool.subject = CollectionSubject::Shared {
        resource: SharedResourceIdentity {
            engine: engine_ids::MSSQL,
            kind: SharedResourceKind::Pool,
            namespace: NativeIdentity::new("fixture-server"),
            native: NativeIdentity::new("fixture-pool"),
        },
    };
    config.inventory.targets.push(pool);
    let preview = Enrollment::preview(&workspace, &config).unwrap();
    let with_pool = Enrollment::resolve(&workspace, &config).unwrap();
    assert_eq!(serde_json::to_value(&preview).unwrap(), serde_json::to_value(&with_pool.summary).unwrap());
    let period = |name| preview.automatic.iter().find(|entry| entry.recipe_id == name).unwrap().every_seconds;
    assert_eq!(period("mssql.tables"), CATALOG_PERIOD_SECONDS);
    assert_eq!(period("mssql.statistics"), STATISTICS_PERIOD_SECONDS);
    assert_eq!(period("mssql.activity"), MIN_ACTIVITY_POLL_SECONDS);
    assert_eq!(period("mssql.deadlock-history"), MIN_ACTIVITY_POLL_SECONDS);
    let schedules = with_pool.inventory.as_ref().unwrap().targets.iter().flat_map(|target| &target.schedules);
    assert!(
        schedules.map(|schedule| SchedulingScope::Resource.reservation(schedule, 0)).sum::<u64>() <= CAPACITY_UNITS
    );
    let mut enrolled = preview
        .automatic
        .iter()
        .filter(|entry| entry.target == "fixture-pool")
        .map(|entry| entry.recipe_id.as_str())
        .collect::<Vec<_>>();
    enrolled.sort_unstable();
    assert_eq!(
        enrolled,
        ["mssql.memory-failures", "mssql.pool-operational", "mssql.pool-resource-history", "mssql.pool-wait-counters",]
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

/// Databases with standard monitoring and two more reads, each in the pool that is given for it.
#[cfg(feature = "mssql")]
fn five_databases(
    root: &Path,
    groups: &[&str],
    declaration: ProviderDeclaration,
) -> (CollectorConfig, Workspace, Arc<AtomicUsize>) {
    let (mut config, workspace, calls) = builtin_mssql_workspace(root, declaration);
    let budget = CollectionBudget { total_timeout_ms: 15_000, statement_timeout_ms: 1_500, ..Default::default() };
    config.monitoring = MonitoringPolicy::Standard { budget: Some(budget.clone()) };
    let mut template = config.inventory.targets.remove(0);
    for (dataset, id, every_seconds) in
        [(MssqlDataset::HyperscaleLogComponents, "log", 900), (MssqlDataset::Tuning, "tuning", 3600)]
    {
        template.schedules.push(FleetSchedule {
            id: id.into(),
            collection: ScheduledCollection::Snapshot {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(dataset)),
            },
            every_seconds,
            jitter_seconds: 0,
            budget: budget.clone(),
        });
    }
    for (index, group) in groups.iter().enumerate() {
        let name = format!("database-{index}");
        let mut stored = workspace.store.get("fixture").unwrap();
        stored.id.clear();
        stored.database = Some(name.clone());
        workspace.store.put(&name, stored).unwrap();
        config.inventory.targets.push(FleetTarget {
            id: name.clone(),
            connection: name,
            admission_group: (*group).into(),
            ..template.clone()
        });
    }
    (config, workspace, calls)
}

/// What each of these databases is read for.
#[cfg(feature = "mssql")]
pub(super) fn standard_schedules(groups: &[&str]) -> Vec<FleetSchedule> {
    let root = tempfile::tempdir().unwrap();
    let (config, workspace, _) = five_databases(root.path(), groups, declared_today());
    Enrollment::resolve(&workspace, &config).unwrap().inventory.unwrap().targets.remove(0).schedules
}

#[cfg(feature = "mssql")]
#[test]
fn five_databases_share_three_groups_without_losing_polls_history_or_the_supplemental_jobs() {
    let today = in_standard_monitoring(&declared_today()).len();
    assert!(today >= 21, "a read of standard monitoring is gone: {today}");
    for (declaration, reads) in [(declared_today(), today), (declared_with_one_more(), today + 1)] {
        let root = tempfile::tempdir().unwrap();
        let groups = ["west", "west", "north", "east", "east"];
        let (config, workspace, calls) = five_databases(root.path(), &groups, declaration);
        let preview = Enrollment::preview(&workspace, &config).unwrap();
        let enrollment = Enrollment::resolve(&workspace, &config).unwrap();
        assert_eq!(serde_json::to_value(&preview).unwrap(), serde_json::to_value(&enrollment.summary).unwrap());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(preview.explicit_schedules, 10);
        assert_eq!(preview.automatic.len(), 5 * reads);
        for target in &enrollment.inventory.unwrap().targets {
            let period = |name| target.schedules.iter().find(|job| job.id == name).unwrap().every_seconds;
            assert_eq!(period("log"), 900);
            assert_eq!(period("tuning"), 3600);
            assert_eq!(period("mssql.activity"), 60);
            assert_eq!(period("mssql.deadlock-history"), 60);
            assert_eq!(period("mssql.query-history"), enrollment::QUERY_STEP_SECONDS);
            assert_eq!(period("mssql.tables"), CATALOG_PERIOD_SECONDS);
        }
    }
}

/// The planner leaves a poll enough room for the longest other read of its server. By default that is ClickHouse's
/// operational read or its node health read, which may take 60 seconds each. If their limit falls, so does this period.
fn clickhouse_poll_seconds(recipes: &[RecipeDescriptor]) -> u32 {
    let baselines = recipes.iter().filter(|recipe| recipe.purpose.serves(RecipePurpose::Baseline));
    let longest = baselines.map(|recipe| minimum_collection_slot(&recipe.budget) - RESOURCE_GAP).max().unwrap();
    // The room is the longest read and its 2 seconds of rest. The poll takes 4 seconds with its own rest, and both fit
    // into three quarters of the period.
    let seconds = longest.as_secs() as u32 + 2 + 4;
    (seconds * 4).div_ceil(3)
}

fn distinct(subjects: impl Iterator<Item = RecipeSubject>) -> Vec<RecipeSubject> {
    let mut distinct = Vec::new();
    for subject in subjects {
        if !distinct.contains(&subject) {
            distinct.push(subject);
        }
    }
    distinct
}

/// A collector with one target for each of these subjects, whose configuration says nothing about a budget.
fn without_configured_budget(
    root: &Path,
    registration: ProviderRegistration,
    subjects: &[RecipeSubject],
) -> (CollectorConfig, Workspace) {
    let engine = registration.engine().clone();
    let mut config = config(root);
    config.source_credentials.clear();
    config.monitoring = MonitoringPolicy::default();
    let mut template = config.inventory.targets.remove(0);
    template.schedules.clear();
    for (index, subject) in subjects.iter().enumerate() {
        config.inventory.targets.push(FleetTarget {
            id: format!("target-{index}"),
            subject: crate::registry::played_subject(&engine, subject),
            ..template.clone()
        });
    }
    let runtime = CollectorRuntime::empty(Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(engine.clone(), registration)
        .unwrap();
    let workspace = runtime.host(&config.workspace);
    let mut stored = workspace.store.get("fixture").unwrap();
    stored.engine = engine;
    stored.auth = AuthKind::PASSWORD;
    stored.password_env = Some("PATH".into());
    workspace.store.put("fixture", stored).unwrap();
    (config, workspace)
}

/// The incidents about an error in its log, about a member that its group or cluster lacks and about a thread pool that
/// stands still need these reads, and nobody would schedule them by hand. MySQL and MariaDB are one engine here. A read
/// that only the other one has is refused as soon as the server says its version.
#[cfg(feature = "mysql")]
#[test]
fn a_mysql_server_in_the_inventory_gives_its_errors_and_its_state_without_a_schedule_of_its_own() {
    let root = tempfile::tempdir().unwrap();
    let registration = crate::registry::registration(engine_ids::MYSQL).unwrap();
    let server = RecipeSubject::Shared(SharedResourceKind::Instance);
    let (config, workspace) = without_configured_budget(root.path(), registration, &[server]);
    let plan = Enrollment::resolve(&workspace, &config).unwrap();
    let reads = plan.summary.automatic.iter().map(|read| (read.recipe_id.as_str(), read.every_seconds));
    let expected = [
        ("mysql.native-failures", 300),
        ("mysql.group-replication", 300),
        ("mariadb.galera", 60),
        ("mariadb.thread-pool", 60),
    ];
    assert_eq!(reads.collect::<Vec<_>>(), expected);
}

/// Its own limit can allow a read far more, for a configuration that asks for it. SQL Server's query history has 100,000.
#[test]
fn a_poll_lists_1000_sessions_and_no_other_read_takes_more_than_500_rows_unless_a_budget_is_configured() {
    let mut scheduled = 0;
    let mut wrong = Vec::new();
    for owner in culprit_portable_roster::builtin_roster().engines() {
        let Ok(registration) = crate::registry::registration(owner.id()) else { continue };
        let recipes = registration.telemetry_recipes().iter().filter(|recipe| {
            recipe.purpose.serves(RecipePurpose::Baseline)
                && matches!(recipe.admission, RecipeAdmission::BuiltinSafety(_))
        });
        for subject in distinct(recipes.flat_map(|recipe| recipe.subjects.iter().copied())) {
            let root = tempfile::tempdir().unwrap();
            let registration = crate::registry::registration(owner.id()).unwrap();
            let (config, workspace) = without_configured_budget(root.path(), registration, &[subject]);
            let plan = Enrollment::resolve(&workspace, &config).unwrap();
            let unplanned = plan.summary.gaps.iter().find(|gap| {
                matches!(
                    gap.reason,
                    MonitoringGapReason::InfeasibleCadence
                        | MonitoringGapReason::ScheduleCapacity
                        | MonitoringGapReason::Capacity
                )
            });
            assert!(unplanned.is_none(), "{} {subject:?}: {unplanned:?}", owner.id());
            for read in plan.inventory.unwrap().targets.iter().flat_map(|target| &target.schedules) {
                scheduled += 1;
                let expected = match read.collection {
                    ScheduledCollection::Activity { .. } => 1_000..=1_000,
                    _ => 1..=500,
                };
                if !expected.contains(&read.budget.max_snapshot_rows) {
                    wrong.push((read.id.clone(), read.budget.max_snapshot_rows));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "reads with another number of rows: {wrong:?}");
    assert!(scheduled > 0);
}

/// The list of sessions is the poll's own rule. A budget is a rule for everything that the collector reads.
#[cfg(feature = "mssql")]
#[test]
fn a_poll_and_a_catalog_read_share_a_configured_limit_and_have_their_own_without_one() {
    let root = tempfile::tempdir().unwrap();
    let (mut config, workspace, _) = builtin_mssql_workspace(root.path(), declared_today());
    for (configured, sessions, tables, followup) in
        [(None, 1_000, 500, 500), (Some(300), 300, 300, 300), (Some(5_000), 1_000, 5_000, 5_000)]
    {
        let budget = configured.map(|rows| CollectionBudget { max_snapshot_rows: rows, ..Default::default() });
        config.monitoring = MonitoringPolicy::Standard { budget };
        let plan = Enrollment::resolve(&workspace, &config).unwrap();
        let schedules = &plan.inventory.as_ref().unwrap().targets[0].schedules;
        let rows = |id: &str| schedules.iter().find(|read| read.id == id).unwrap().budget.max_snapshot_rows;
        assert_eq!((rows("mssql.activity"), rows("mssql.tables")), (sessions, tables), "{configured:?}");
        let asked = plan
            .backend(&workspace)
            .investigation_budget("fixture", &CollectionSubject::Database, TelemetryCollection::Activity)
            .unwrap()
            .unwrap();
        assert_eq!(asked.max_snapshot_rows, followup, "{configured:?}: a question after a poll");
    }
}

/// Only a poll that counts as looking for incidents gets the 60 seconds. Every other read waits longer.
#[test]
fn every_activity_and_deadlock_read_of_every_engine_is_polled_each_minute() {
    let mut polls = 0;
    let mut wrong = Vec::new();
    for owner in culprit_portable_roster::builtin_roster().engines() {
        let engine = owner.id();
        let registration = crate::registry::registration(engine.clone()).unwrap();
        let recipes = registration.telemetry_recipes().to_vec();
        let expected: Vec<_> = recipes
            .iter()
            .filter(|recipe| {
                recipe.purpose.serves(RecipePurpose::Baseline)
                    && matches!(recipe.admission, RecipeAdmission::BuiltinSafety(_))
                    && matches!(
                        recipe.selector,
                        RecipeSelector::Collection(
                            TelemetryCollection::Activity | TelemetryCollection::DeadlockHistory
                        )
                    )
            })
            .flat_map(|recipe| recipe.subjects.iter().map(move |subject| (recipe, *subject)))
            .collect();
        if expected.is_empty() {
            continue;
        }
        let subjects = distinct(expected.iter().map(|(_, subject)| *subject));
        let root = tempfile::tempdir().unwrap();
        let (config, workspace) = without_configured_budget(root.path(), registration, &subjects);
        let preview = Enrollment::preview(&workspace, &config).unwrap();
        for (recipe, subject) in expected {
            let target = format!("target-{}", subjects.iter().position(|known| *known == subject).unwrap());
            let schedule =
                preview.automatic.iter().find(|entry| entry.target == target && entry.recipe_id == recipe.id);
            let period = schedule.map(|entry| entry.every_seconds);
            let wanted = match recipe.id.as_str() {
                "clickhouse.activity" => clickhouse_poll_seconds(&recipes),
                _ => MIN_ACTIVITY_POLL_SECONDS,
            };
            polls += 1;
            if period != Some(wanted) {
                let CollectionBudget { max_queries, statement_timeout_ms, total_timeout_ms, .. } = recipe.budget;
                wrong.push(format!(
                    "{engine}: {} runs every {period:?} seconds instead of {wanted}. It may send {max_queries} statements, \
                     each for {statement_timeout_ms} ms and all for {total_timeout_ms} ms",
                    recipe.id
                ));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "A poll that may send too many statements or take too long counts as background work (`ScheduleClass::for_read`). It then \
         waits for minutes, and other reads go first. Make it smaller: {wrong:#?}"
    );
    assert!(polls > 0);
}

#[cfg(feature = "postgres")]
#[test]
fn standard_builtin_pg_profile_selectors_enroll_every_approved_baseline_of_a_database() {
    let root = tempfile::tempdir().unwrap();
    let mut config = config(root.path());
    config.inventory.targets[0].schedules.clear();
    config.source_credentials.clear();
    config.monitoring = MonitoringPolicy::default();
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let registration = ProviderRegistration::declared_with(
        culprit_provider_roster::postgres::declaration(),
        Arc::new(move |_, _| {
            count.fetch_add(1, Ordering::SeqCst);
            panic!("metadata-only enrollment cannot open a provider")
        }),
    )
    .unwrap();
    let runtime = CollectorRuntime::empty(std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(engine_ids::POSTGRES, registration)
        .unwrap();
    let workspace = runtime.host(&config.workspace);
    let mut stored = workspace.store.get("fixture").unwrap();
    stored.engine = engine_ids::POSTGRES;
    stored.auth = AuthKind::NONE;
    workspace.store.put("fixture", stored).unwrap();

    let plan = Enrollment::resolve(&workspace, &config).unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let mut enrolled: Vec<&str> = plan.summary.automatic.iter().map(|entry| entry.recipe_id.as_str()).collect();
    enrolled.sort_unstable();
    assert_eq!(enrolled, postgres_baselines());
    assert!(
        plan.profiles.values().all(|profile| profile.qualification().is_none() && profile.builtin_policy().is_some())
    );
}

/// Only a build that has the tests of these servers can name them.
#[cfg(all(feature = "mysql-native-tests", feature = "postgres-native-tests", feature = "yugabyte-native-tests"))]
pub(super) mod at_a_real_server;
#[cfg(feature = "mysql-native-tests")]
mod mysql_native_tests;
#[cfg(any(feature = "postgres-native-tests", feature = "mysql-native-tests", feature = "yugabyte-native-tests"))]
mod native_support;
#[cfg(feature = "postgres-native-tests")]
mod native_tests;
#[cfg(feature = "yugabyte-native-tests")]
mod yugabyte_native_tests;
