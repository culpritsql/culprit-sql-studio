//! Synthetic native rows pass through the real capture, Outbox, scan and report owners; no database is contacted.

use super::*;
use crate::capture_fixtures::cached_runtime::cached_runtime_evidence_cases;
use culprit_admission::SourceGate;
use culprit_core::telemetry::*;
use culprit_model::{coverage::SourceState, identity::DatabaseLocation};
use culprit_model::{
    coverage::StateSourceCoverage,
    error::Result,
    error_detail::{CollectionStop, DeliveryProblem},
    identity::NativeIdentity,
    plan::digest,
    snapshot_options::SnapshotOptions,
};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::reports::statements::CompletedSpillState;
use culprit_portable_roster::engine_ids;
use culprit_protocol::{
    CollectionBudget, CollectionStatus, CollectionSubject, CollectionTarget, DiagnosticEvidenceRef, SourceShutdown,
    TelemetryRange, TelemetryStream, collector_fleet::DiagnosticAttemptReceipt,
};
use culprit_read::cancellation::CollectionCancellation;
use culprit_workspace::collector::capture;
use culprit_workspace::collector::capture::SourceFactory;
use culprit_workspace::collector::outbox::CompletedCaptureBudget;
use culprit_workspace::collector::outbox::Outbox;
use culprit_workspace::collector::outbox::OutboxDelivery;
use culprit_workspace::{
    CompletedCaptureAnalysis, CompletedCaptureScanInput, LocalCaptureAnalysisKind, LocalCaptureById,
    LocalCaptureIdReader, LocalCaptureRequest, LocalCaptureRoute, LocalCapturedAnalysis, OutboxCaptureReader,
    OutboxLocalCaptureReader, ScanAttachment,
};

mod database_performance_counters;
mod full_text_populations;
mod hyperscale_log_components;
mod memory_clerks;
mod registered_originals;
mod source_overhead;
mod table_memory;
mod tempdb_metadata_memory;

fn mysql_snapshots() -> PopulationSnapshots {
    snapshots_from(include_str!("../../../../fixtures/mysql-demo.json"))
}

async fn attach(
    workspace: &Workspace,
    name: &str,
    attachment: ScanAttachment,
    original: LocalCaptureById,
) -> Result<Box<culprit_core::Report>> {
    crate::observed::run(workspace, culprit_core::ProviderReadKind::Scan, async |operation| {
        let route = workspace.capture_local_scan(name, attachment)?;
        route.attach(&options(), None, original, operation).await
    })
    .await
}

/// A real second row keeps a missing connection from standing in for a provenance refusal.
async fn assert_mssql_capture_cannot_move(
    workspace: &Workspace,
    attachment: ScanAttachment,
    original: LocalCaptureById,
) {
    let other = "another-connection";
    workspace.connections().add(crate::observed::fixture_reader(other, &engine_ids::MSSQL)).unwrap();
    let error = attach(workspace, other, attachment, original).await.unwrap_err();
    assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::InvalidContract)));
    assert!(workspace.reports().history(other).unwrap().is_empty());
}

#[derive(Clone)]
struct CapturedRows {
    roster: Arc<culprit_model::Roster>,
    source: CollectionDescription,
    records: Vec<TelemetryRecord>,
}
#[async_trait]
impl SourceFactory<culprit_core::telemetry::BuiltinCaptureFiles> for CapturedRows {
    fn capture_admission(&self) -> Arc<dyn capture::CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>> {
        self.roster.clone()
    }

    async fn open(&self, request: &CollectionRequest) -> Result<Box<dyn TelemetrySource>> {
        self.source.matches_request(request).unwrap();
        Ok(Box::new(self.clone()))
    }
}
#[async_trait]
impl TelemetrySource for CapturedRows {
    async fn describe(&mut self) -> Result<CollectionDescription> {
        Ok(self.source.clone())
    }
    fn query_count(&self) -> u32 {
        0
    }
    async fn read_page(&mut self, stream: TelemetryStream, cursor: Option<&str>) -> Result<CollectionRead> {
        assert_eq!(self.source.observation.collection().source_streams(), &[stream]);
        assert!(cursor.is_none());
        Ok(CollectionRead::Page { records: std::mem::take(&mut self.records), next_cursor: None })
    }
    async fn finish(&mut self) -> Result<SourceCompletion> {
        assert!(self.records.is_empty());
        Ok(SourceCompletion::Verified)
    }
    async fn close(&mut self) -> SourceShutdown {
        SourceShutdown::Quiescent
    }
}

/// Keep the same issued connection alive when original files are removed before offline replay.
struct Issuer {
    home: tempfile::TempDir,
    workspace: Workspace,
    secrets: Arc<culprit_workspace::secrets::Memory>,
}

impl Issuer {
    fn new(connection: &str, engine: &culprit_model::EngineId) -> Arc<Self> {
        let home = tempfile::tempdir().unwrap();
        let roster = Arc::new(culprit_portable_roster::builtin_roster());
        let secrets = Arc::new(culprit_workspace::secrets::Memory::default());
        let workspace = Workspace::create_in(home.path().join("workspace"), roster, secrets.clone()).unwrap();
        workspace.connections().add(crate::observed::fixture_reader(connection, engine)).unwrap();
        Arc::new(Self { home, workspace, secrets })
    }
}

struct Captured {
    _home: tempfile::TempDir,
    issuer: Arc<Issuer>,
    roster: Arc<culprit_model::Roster>,
    connection: String,
    route: culprit_workspace::store::StoredConnection,
    outbox: Outbox,
    directory: std::path::PathBuf,
    manifest: CollectionManifest,
    attempt: DiagnosticAttemptReceipt,
    rows: Vec<TelemetryRecord>,
}
impl Captured {
    async fn new(partial: bool) -> Self {
        Self::with_incarnation(partial, Some("controlled-native-database-guid")).await
    }
    async fn with_incarnation(partial: bool, incarnation: Option<&str>) -> Self {
        let (mut source, rows) = cached_runtime_evidence_cases().pop().unwrap();
        let mut database = snapshots().requested.identity.unwrap();
        database.incarnation = incarnation.map(str::to_owned);
        source.target = database.into();
        let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } = &mut source.observation
        else {
            panic!()
        };
        header.sources[0] = StateSourceCoverage::observed(header.sources[0].source.clone(), 1, !partial);
        Self::from_source("shop", source, rows).await
    }
    async fn from_source(connection: &str, source: CollectionDescription, rows: Vec<TelemetryRecord>) -> Self {
        let issuer = Issuer::new(connection, &source.target.engine());
        Self::on(issuer, connection, source, rows).await
    }

    async fn next(&self, source: CollectionDescription, rows: Vec<TelemetryRecord>) -> Self {
        Self::on(self.issuer.clone(), &self.connection, source, rows).await
    }

    async fn on(
        issuer: Arc<Issuer>,
        connection: &str,
        source: CollectionDescription,
        rows: Vec<TelemetryRecord>,
    ) -> Self {
        let home = tempfile::tempdir().unwrap();
        let roster = Arc::new(culprit_portable_roster::builtin_roster());
        let route = culprit_workspace::store::Store::new(issuer.workspace.paths()).get(connection).unwrap();
        let mut outbox = Outbox::create(roster.clone(), &home.path().join("outbox"), Default::default()).unwrap();
        let subject = match &source.target {
            CollectionTarget::ConfiguredConnection(_) => panic!("native fixture cannot represent collector control"),
            CollectionTarget::Database(_) => CollectionSubject::Database,
            CollectionTarget::Shared(resource) => CollectionSubject::Shared { resource: resource.clone() },
        };
        let request = CollectionRequest {
            subject,
            selection: match &source.observation {
                history if history.collection() == TelemetryCollection::ResourceHistory => {
                    let TelemetryRange::TimeWindow { from, until } = history.range().unwrap() else {
                        panic!("history fixture requires native time bounds")
                    };
                    CollectionSelection::ResourceHistory { from, until }
                }
                SourceObservation::Snapshot {
                    header: None,
                    scope:
                        Some(culprit_core::facts::EngineFact::Mssql(
                            culprit_core::facts::MssqlFact::FullTextPopulationsScope { target, .. },
                        )),
                    ..
                } => culprit_core::facts::mssql::full_text_populations_selection(target.clone()),
                SourceObservation::Snapshot {
                    header: None,
                    scope:
                        Some(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::TableMemoryScope {
                            target,
                            ..
                        })),
                    ..
                } => culprit_core::facts::mssql::table_memory_selection(target.clone()),
                _ => CollectionSelection::plain_snapshot(source.observation.snapshot().unwrap().dataset),
            },
            budget: CollectionBudget::default(),
        };
        let capture_route =
            culprit_workspace::collector::outbox::CaptureRoute { id: &route.id, generation: &route.generation };
        let mut lease = outbox.reserve_saved(connection, &request, capture_route).await.unwrap();
        let directory = lease.directory().to_owned();
        let identity = lease.identity().clone();
        let source = CapturedRows { roster: roster.clone(), source, records: rows.clone() };
        let manifest = capture::collect(
            &SourceGate::default(),
            &source,
            request,
            &directory,
            identity,
            &CollectionCancellation::default(),
            Some(&mut lease),
        )
        .await
        .unwrap();
        assert_eq!(manifest.status, CollectionStatus::Complete);
        lease.finish().await.unwrap();
        let attempt = outbox.attempt_receipt(&manifest.capture, None).await.unwrap();
        Self {
            _home: home,
            issuer,
            roster,
            connection: connection.into(),
            route,
            outbox,
            directory,
            manifest,
            attempt,
            rows,
        }
    }

    fn workspace(
        &self,
        snapshots: PopulationSnapshots,
        shutdown: SourceShutdown,
    ) -> (Arc<Issuer>, Workspace, Arc<NativeState>) {
        let roster = Arc::new(
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshots.requested.server.engine)).unwrap(),
        );
        let workspace = Workspace::open_in(self.issuer.home.path().join("workspace"), roster.clone())
            .with_secrets(self.issuer.secrets.clone())
            .unwrap();
        let (workspace, state) = install_native_provider(workspace, roster, snapshots, shutdown);
        (self.issuer.clone(), workspace, state)
    }

    async fn read(&self, attachment: ScanAttachment) -> LocalCaptureById {
        let route = self.issuer.workspace.capture_local_scan(&self.connection, attachment).unwrap();
        let reader = OutboxLocalCaptureReader::delivery(
            self.outbox.delivery(),
            CompletedCaptureBudget::default(),
            self.roster.clone(),
        )
        .unwrap();
        let guard = culprit_model::limits::OperationGuard::new(reader.timeout()).unwrap();
        reader.analyze(route.request(&self.manifest.capture.observation_id, guard.handle())).await.unwrap()
    }

    async fn analyze(&self, analysis: LocalCaptureAnalysisKind) -> LocalCapturedAnalysis {
        let reader = OutboxCaptureReader::delivery(
            self.outbox.delivery(),
            CompletedCaptureBudget::default(),
            self.roster.clone(),
        )
        .unwrap();
        let guard = culprit_model::limits::OperationGuard::new(std::time::Duration::from_secs(5)).unwrap();
        self.issuer
            .workspace
            .analyze_local_capture(
                &reader,
                LocalCaptureRequest {
                    route: Some(LocalCaptureRoute { id: &self.route.id, generation: &self.route.generation }),
                    connection: &self.connection,
                    observation_id: &self.manifest.capture.observation_id,
                    analysis,
                    operation: guard.handle(),
                },
            )
            .await
            .unwrap()
    }

    fn input<'a>(
        &'a self,
        delivery: &'a OutboxDelivery,
        cancellation: &'a CollectionCancellation,
    ) -> CompletedCaptureScanInput<'a> {
        CompletedCaptureScanInput {
            delivery,
            analysis: CompletedCaptureAnalysis::new(culprit_core::LocalCaptureAnalysisKind::Mssql(
                culprit_core::local_capture_analysis::MssqlCaptureAnalysis::CompletedSpills,
            )),
            attempt: &self.attempt,
            budget: CompletedCaptureBudget::default(),
            cancellation,
        }
    }
    fn source(&self) -> &CollectionDescription {
        self.manifest.description.as_ref().unwrap()
    }
    fn reference(&self) -> DiagnosticEvidenceRef {
        let row = ExportedRecord::new(self.source(), &self.attempt.capture, self.rows[0].clone()).unwrap();
        DiagnosticEvidenceRef::from_export(self.source(), self.attempt.manifest_sha256.as_deref().unwrap(), &row, 0)
            .unwrap()
    }
    fn batch(&self) -> PopulationSnapshots {
        let mut batch = snapshots();
        let database = self.source().target.database().unwrap();
        for snapshot in std::iter::once(&mut batch.requested).chain(batch.populations.iter_mut()) {
            snapshot.bind_identity(database.clone());
        }
        batch
    }
    fn body(&self) -> std::path::PathBuf {
        self.directory.join(&self.manifest.files[0].file)
    }
}

fn assert_captured(report: &culprit_core::Report, original: &Captured) {
    let read = culprit_core::facts::mssql::cached_runtime(&report.snapshot).unwrap();
    assert!(matches!(read.origin, CachedRuntimeReadOrigin::Captured { .. }));
    assert_eq!(read.description, *original.source());
    assert_eq!(read.captured_references().unwrap(), Some(vec![original.reference()]));
    let view = report.sections.completed_spills().unwrap();
    assert_eq!(view.entries[0].observation.captured(), Some(&original.reference()));
    assert_eq!(view.entries[0].state, CompletedSpillState::RecordedSpills);
    assert_eq!(view.entries[0].metrics[0].text.as_deref(), Some("9007199254740993"));
    assert_eq!(view.context.observed_from, "2020-01-01T12:00:00Z");
    assert_ne!(view.context.observed_from, report.snapshot.taken_at);
    let retained = report.evidence.as_ref().unwrap().collected.as_ref().unwrap();
    assert_eq!(culprit_core::facts::mssql::cached_runtime(retained), Some(read));
}

#[tokio::test]
async fn a_ready_original_capture_is_authenticated_before_one_normal_scan_and_survives_saved_report_replay() {
    let captured = Captured::new(false).await;
    let (_home, workspace, state) = captured.workspace(captured.batch(), SourceShutdown::Quiescent);
    let report = crate::observed::run(&workspace, culprit_core::ProviderReadKind::Scan, async |operation| {
        workspace
            .scan_with_completed_capture(
                "shop",
                &options(),
                captured.input(&captured.outbox.delivery(), &CollectionCancellation::default()),
                operation,
            )
            .await
    })
    .await
    .unwrap();
    assert_captured(&report, &captured);
    assert_eq!(state.acquisitions.load(Ordering::SeqCst), 1);
    assert_eq!(state.deadlocks.load(Ordering::SeqCst), 1);
    assert_eq!(state.events.load(Ordering::SeqCst), 1);
    assert_eq!(state.active.load(Ordering::SeqCst), 0);
    assert_eq!(state.analyzed.lock().unwrap().len(), 3, "existing owner checks run only after provider drop");
    let reopened = workspace.reports().at("shop", &report.snapshot.id).unwrap();
    assert_captured(&reopened, &captured);
    assert_eq!(state.acquisitions.load(Ordering::SeqCst), 1, "replay opens no source");
    for population in ["1", "7"] {
        let selected = workspace
            .reports()
            .latest(
                "shop",
                culprit_workspace::ReportOptions {
                    window_minutes: None,
                    population: Some(&NativeIdentity::new(population)),
                },
            )
            .unwrap()
            .unwrap();
        assert!(culprit_core::facts::mssql::cached_runtime(&selected.snapshot).is_none());
        assert!(selected.sections.completed_spills().is_none());
    }
}

#[tokio::test]
async fn the_population_api_attaches_a_partial_native_population_once_without_copying_it_into_execution_groups() {
    let captured = Captured::new(true).await;
    let (_home, workspace, state) = captured.workspace(captured.batch(), SourceShutdown::Quiescent);
    let reports = crate::observed::run(&workspace, culprit_core::ProviderReadKind::Scan, async |operation| {
        workspace
            .scan_populations_with_completed_capture(
                "shop",
                &options(),
                captured.input(&captured.outbox.delivery(), &CollectionCancellation::default()),
                operation,
            )
            .await
    })
    .await
    .unwrap();
    assert_captured(&reports.requested, &captured);
    let read = culprit_core::facts::mssql::cached_runtime(&reports.requested.snapshot).unwrap();
    assert!(read.read_complete);
    assert_eq!(read.description.observation.snapshot().unwrap().sources[0].state, SourceState::Partial);
    let view = reports.requested.sections.completed_spills().unwrap();
    assert!(view.read_complete);
    assert_eq!(view.sources[0].state, SourceState::Partial);
    assert_eq!(reports.populations.len(), 2);
    assert!(
        reports.populations.iter().all(|report| culprit_core::facts::mssql::cached_runtime(&report.snapshot).is_none()
            && report.sections.completed_spills().is_none())
    );
    assert_eq!(state.acquisitions.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_proven_native_database_rename_and_endpoint_alias_preserve_the_original_captured_descriptor() {
    let captured = Captured::new(false).await;
    let mut batch = captured.batch();
    for snapshot in std::iter::once(&mut batch.requested).chain(batch.populations.iter_mut()) {
        let mut database = snapshot.identity.clone().unwrap();
        database.database = "renamed-shop".into();
        database.location =
            DatabaseLocation::Server { host: "new-native-route.invalid".into(), port: 1444, instance: None };
        snapshot.server.database = database.database.clone();
        snapshot.bind_identity(database);
    }
    let (_home, workspace, _) = captured.workspace(batch, SourceShutdown::Quiescent);
    let report = crate::observed::run(&workspace, culprit_core::ProviderReadKind::Scan, async |operation| {
        workspace
            .scan_with_completed_capture(
                "shop",
                &options(),
                captured.input(&captured.outbox.delivery(), &CollectionCancellation::default()),
                operation,
            )
            .await
    })
    .await
    .unwrap();
    assert_eq!(report.snapshot.server.database, "renamed-shop");
    assert_captured(&report, &captured);
}

#[tokio::test]
async fn unknown_or_conflicting_native_database_authority_refuses_attachment_before_any_report_is_published() {
    for change in ["unknown-capture", "unknown-scan", "replacement", "missing", "engine", "identity-database"] {
        let captured = Captured::with_incarnation(
            false,
            (change != "unknown-capture").then_some("controlled-native-database-guid"),
        )
        .await;
        let mut batch = captured.batch();
        for snapshot in std::iter::once(&mut batch.requested).chain(batch.populations.iter_mut()) {
            match change {
                "unknown-scan" => snapshot.identity.as_mut().unwrap().incarnation = None,
                "replacement" => {
                    snapshot.identity.as_mut().unwrap().incarnation = Some("replacement-native-database-guid".into())
                }
                "missing" => snapshot.identity = None,
                "engine" => snapshot.identity.as_mut().unwrap().engine = engine_ids::POSTGRES,
                "identity-database" => snapshot.identity.as_mut().unwrap().database = "unrelated-native-label".into(),
                _ => {}
            }
        }
        let (_home, workspace, state) = captured.workspace(batch, SourceShutdown::Quiescent);
        let selected = SnapshotOptions { workload_population: Some(NativeIdentity::new("7")), ..options() };
        let error = crate::observed::run(&workspace, culprit_core::ProviderReadKind::Scan, async |operation| {
            workspace
                .scan_with_completed_capture(
                    "shop",
                    &selected,
                    captured.input(&captured.outbox.delivery(), &CollectionCancellation::default()),
                    operation,
                )
                .await
        })
        .await
        .unwrap_err();
        if matches!(change, "engine" | "identity-database") {
            let expected = culprit_model::error::Error::invalid(culprit_model::t!("collection.invalid_source"));
            assert_eq!(error.code, expected.code, "{change}");
            assert_eq!(error.message, expected.message, "{change}");
        } else {
            assert_eq!(
                error.detail,
                Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::InvalidContract)),
                "{change}"
            );
        }
        assert!(workspace.reports().history("shop").unwrap().is_empty(), "{change}");
        assert_eq!(state.active.load(Ordering::SeqCst), 0, "the original scan owner is settled before refusal");
    }
}

#[tokio::test]
async fn an_existing_requested_read_is_never_overwritten_even_by_the_same_authenticated_capture() {
    let captured = Captured::new(false).await;
    let existing = captured
        .outbox
        .delivery()
        .completed_snapshot(
            &captured.attempt,
            SnapshotDataset::Mssql(MssqlDataset::CachedRuntime),
            CompletedCaptureBudget::default(),
            &CollectionCancellation::default(),
        )
        .await
        .unwrap()
        .into_cached_runtime_read()
        .unwrap();
    let mut batch = captured.batch();
    culprit_core::facts::mssql::set_cached_runtime(&mut batch.requested, Some(Box::new(existing)));
    let (_home, workspace, state) = captured.workspace(batch, SourceShutdown::Quiescent);
    let error = crate::observed::run(&workspace, culprit_core::ProviderReadKind::Scan, async |operation| {
        workspace
            .scan_with_completed_capture(
                "shop",
                &options(),
                captured.input(&captured.outbox.delivery(), &CollectionCancellation::default()),
                operation,
            )
            .await
    })
    .await
    .unwrap_err();
    assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Conflict)));
    assert!(workspace.reports().history("shop").unwrap().is_empty());
    assert_eq!(state.active.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn cancellation_tampering_and_local_byte_refusal_cannot_construct_a_scan_provider() {
    for refusal in ["cancelled", "body", "manifest", "bytes"] {
        let captured = Captured::new(false).await;
        let (_home, workspace, state) = captured.workspace(captured.batch(), SourceShutdown::Quiescent);
        let cancellation = CollectionCancellation::default();
        if refusal == "cancelled" {
            cancellation.cancel();
        }
        if refusal == "body" {
            let original = std::fs::read_to_string(captured.body()).unwrap();
            let changed = original.replace("9007199254740993", "9007199254740994");
            assert_ne!(original, changed);
            std::fs::write(captured.body(), changed).unwrap();
        }
        let mut attempt = captured.attempt.clone();
        if refusal == "manifest" {
            attempt.manifest_sha256 = Some(digest(b"not-the-original-manifest"));
        }
        let delivery = captured.outbox.delivery();
        let budget = if refusal == "bytes" {
            CompletedCaptureBudget { max_bytes: 1, ..Default::default() }
        } else {
            CompletedCaptureBudget::default()
        };
        let error = crate::observed::run(&workspace, culprit_core::ProviderReadKind::Scan, async |operation| {
            workspace
                .scan_with_completed_capture(
                    "shop",
                    &options(),
                    CompletedCaptureScanInput {
                        delivery: &delivery,
                        analysis: CompletedCaptureAnalysis::new(culprit_core::LocalCaptureAnalysisKind::Mssql(
                            culprit_core::local_capture_analysis::MssqlCaptureAnalysis::CompletedSpills,
                        )),
                        attempt: &attempt,
                        budget,
                        cancellation: &cancellation,
                    },
                    operation,
                )
                .await
        })
        .await
        .unwrap_err();
        if refusal == "cancelled" {
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::Cancelled);
        }
        assert_eq!(state.active.load(Ordering::SeqCst), 0, "{refusal}");
        assert_eq!(state.factories.load(Ordering::SeqCst), 0, "{refusal}");
        assert_eq!(state.acquisitions.load(Ordering::SeqCst), 0, "{refusal}");
        assert!(workspace.reports().history("shop").unwrap().is_empty());
    }
}

#[tokio::test]
async fn unconfirmed_scan_shutdown_withholds_the_attached_original_and_all_report_populations() {
    let captured = Captured::new(false).await;
    let (_home, workspace, state) = captured.workspace(captured.batch(), SourceShutdown::Unconfirmed);
    let error = crate::observed::run(&workspace, culprit_core::ProviderReadKind::Scan, async |operation| {
        workspace
            .scan_with_completed_capture(
                "shop",
                &options(),
                captured.input(&captured.outbox.delivery(), &CollectionCancellation::default()),
                operation,
            )
            .await
    })
    .await
    .unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
    assert_eq!(state.active.load(Ordering::SeqCst), 0);
    assert!(state.analyzed.lock().unwrap().is_empty());
    assert!(workspace.reports().history("shop").unwrap().is_empty());
    assert!(workspace.collection_admission_status().await.unwrap().source_quiescence_required);
}

#[tokio::test]
async fn dropping_a_native_scan_future_preserves_existing_ownership_debt_and_never_attaches_or_persists() {
    let captured = Captured::new(false).await;
    let (_home, workspace, state) = captured.workspace(captured.batch(), SourceShutdown::Quiescent);
    state.block_snapshots.store(true, Ordering::SeqCst);
    let delivery = captured.outbox.delivery();
    let cancellation = CollectionCancellation::default();
    let selected_options = options();
    {
        let scanning = crate::observed::run(&workspace, culprit_core::ProviderReadKind::Scan, async |operation| {
            workspace
                .scan_with_completed_capture(
                    "shop",
                    &selected_options,
                    captured.input(&delivery, &cancellation),
                    operation,
                )
                .await
        });
        tokio::pin!(scanning);
        tokio::select! {
            result = &mut scanning => panic!("blocked native fixture completed: {result:?}"),
            _ = state.snapshot_entered.notified() => {},
        }
    }
    assert_eq!(state.active.load(Ordering::SeqCst), 0);
    assert!(state.analyzed.lock().unwrap().is_empty());
    assert!(workspace.reports().history("shop").unwrap().is_empty());
    assert!(
        workspace.collection_admission_status().await.unwrap().source_quiescence_required,
        "dropping a scan is not proof of native shutdown"
    );
}

#[tokio::test]
async fn ordinary_scans_do_not_read_or_attach_existing_local_captures() {
    let captured = Captured::new(false).await;
    let (_home, workspace, state) = captured.workspace(captured.batch(), SourceShutdown::Quiescent);
    std::fs::write(captured.body(), b"not an exported record\n").unwrap();
    let report = crate::observed::run(&workspace, culprit_core::ProviderReadKind::Scan, async |operation| {
        workspace.scan("shop", &options(), operation).await
    })
    .await
    .unwrap();
    assert!(culprit_core::facts::mssql::cached_runtime(&report.snapshot).is_none());
    assert!(report.sections.completed_spills().is_none());
    assert_eq!(state.acquisitions.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn captured_evidence_rejects_unadmitted_or_mismatched_engine_before_opening_provider() {
    use crate::capture_fixtures::{
        full_text_populations::{FullTextPopulationCase, full_text_population_evidence},
        galera::{GaleraCase, galera_evidence},
        group_replication::{GroupReplicationCase, group_replication_evidence},
        hyperscale_log_components::hyperscale_log_component_evidence_cases,
        memory_clerks::{MemoryClerkCase, memory_clerk_evidence},
        table_memory::{TableMemoryCase, table_memory_evidence},
        tempdb_metadata_memory::{TempdbMetadataMemoryCase, tempdb_metadata_memory_evidence},
    };
    use culprit_workspace::collector::analytical::test_support::{LocalCaptureFixture, SourceAcquisitionCase};

    // Bind each original to the correct saved id AND generation. Only its native engine is foreign.
    for (attachment, (source, rows)) in [
        (ScanAttachment::TABLE_MEMORY, table_memory_evidence(TableMemoryCase::Exact)),
        (ScanAttachment::FULL_TEXT_POPULATIONS, full_text_population_evidence(FullTextPopulationCase::ALL[0])),
        (ScanAttachment::TEMPDB_METADATA_MEMORY, tempdb_metadata_memory_evidence(TempdbMetadataMemoryCase::ALL[0])),
        (ScanAttachment::MEMORY_CLERKS, memory_clerk_evidence(MemoryClerkCase::SharedInstance)),
        (ScanAttachment::HYPERSCALE_LOG_COMPONENTS, hyperscale_log_component_evidence_cases().remove(0)),
        (ScanAttachment::GROUP_REPLICATION, group_replication_evidence(GroupReplicationCase::Queued)),
        (ScanAttachment::GALERA, galera_evidence(GaleraCase::Queued)),
    ] {
        let batch = if source.target.engine() == engine_ids::MYSQL { snapshots() } else { mysql_snapshots() };
        let issuer = Issuer::new("shop", &batch.requested.server.engine);
        let captured = Captured::on(issuer, "shop", source, rows).await;
        let (_home, workspace, state) = captured.workspace(batch, SourceShutdown::Quiescent);
        let original = captured.read(attachment).await;
        assert!(attach(&workspace, "shop", attachment, original).await.is_err(), "{attachment:?}");
        assert_eq!(state.factories.load(Ordering::SeqCst), 0, "{attachment:?}");
    }

    let (_home, workspace, state) = workspace(mysql_snapshots(), SourceShutdown::Quiescent);
    let grant = workspace.agent_read("shop").unwrap();
    let binding = grant.local_capture_route();
    let fixture = LocalCaptureFixture::source_acquisition_on(
        "shop",
        SourceAcquisitionCase::Complete,
        Some(culprit_workspace::collector::outbox::CaptureRoute { id: binding.id, generation: binding.generation }),
    )
    .await;
    let route = workspace.capture_local_scan("shop", ScanAttachment::SOURCE_OVERHEAD).unwrap();
    let original = source_overhead::read_by_id(&route, &fixture).await;
    assert!(attach(&workspace, "shop", ScanAttachment::SOURCE_OVERHEAD, original).await.is_err());
    assert_eq!(state.factories.load(Ordering::SeqCst), 0);
}

mod group_replication;

mod galera;

mod managed_instance_resources;

mod index_configuration;

mod indexed_views;

mod process_cpu;
