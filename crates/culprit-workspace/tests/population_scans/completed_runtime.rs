//! Synthetic native rows pass through the real capture, Outbox, scan and report owners; no database is contacted.

use super::*;
use crate::capture_fixtures::cached_runtime::cached_runtime_evidence_cases;
use culprit_admission::SourceGate;
use culprit_core::telemetry::NativeDataset;
use culprit_core::telemetry::*;
use culprit_model::{
    SavedCopy,
    advice_sql::for_any_reader,
    coverage::StateSourceCoverage,
    error::Result,
    error_detail::{CollectionStop, DeliveryProblem},
    identity::NativeIdentity,
    plan::digest,
    snapshot_options::SnapshotOptions,
};
use culprit_model::{coverage::SourceState, identity::DatabaseLocation};
use culprit_mssql::plan_cache::runtime::read::CachedRuntimeReadOrigin;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::reports::statements::CompletedSpillState;
use culprit_native_collector::collector::analytical::test_support::fixture_collection_selection;
use culprit_native_collector::collector::capture;
use culprit_native_collector::collector::capture::SourceFactory;
use culprit_native_collector::collector::outbox::CompletedCaptureBudget;
use culprit_native_collector::collector::outbox::Outbox;
use culprit_native_collector::collector::outbox::OutboxDelivery;
use culprit_portable_roster::engine_ids;
use culprit_protocol::provider_observation::ProviderReadKind;
use culprit_protocol::{
    CollectionBudget, CollectionStatus, CollectionSubject, CollectionTarget, DiagnosticEvidenceRef, SourceShutdown,
    TelemetryStream, collector_fleet::DiagnosticAttemptReceipt,
};
use culprit_workspace::{
    CompletedCaptureAnalysis, CompletedCaptureScanInput, LocalCaptureAnalysisKind, LocalCaptureById,
    LocalCaptureIdReader, LocalCaptureRequest, LocalCaptureRoute, LocalCapturedAnalysis, OutboxCaptureReader,
    OutboxLocalCaptureReader, ScanAttachment,
};
use tokio_util::sync::CancellationToken;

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

const fn mssql_attachment(kind: culprit_mssql::own_reports::MssqlReportKind) -> ScanAttachment {
    ScanAttachment::own(culprit_core::EngineReportKind::Mssql(kind))
}

fn completed_spills(
    sections: &culprit_core::SectionSet,
) -> Option<&culprit_mssql::plan_cache::runtime::spills_report::CompletedSpillReport> {
    sections.engine_reports().find_map(|own| match own {
        culprit_core::EngineReport::Mssql(culprit_mssql::own_reports::MssqlReport::CompletedSpills(v)) => {
            Some(v.as_ref())
        }
        _ => None,
    })
}

async fn attach(
    workspace: &Workspace,
    name: &str,
    attachment: ScanAttachment,
    original: LocalCaptureById,
) -> Result<Box<culprit_core::Report>> {
    crate::observed::run(workspace, ProviderReadKind::Scan, async |operation| {
        let route = workspace.capture_local_scan(name, attachment)?;
        route.attach(&options(), None, original, operation).await
    })
    .await
}

/// Opens the shared copy of a report after it was saved. Each area that holds nothing to hide must say the same in it.
fn shared_replay(workspace: &Workspace, report: &culprit_core::Report) -> culprit_core::Report {
    let roster = workspace.roster();
    let owner = roster.require(&report.snapshot.server.engine).unwrap();
    let shared = culprit_core::redact::redact_snapshot_in(
        &culprit_core::ResolvedSnapshot::open(&report.snapshot, roster, owner).unwrap(),
    )
    .unwrap();
    let analyze = |saved| culprit_core::analysis::analyze_admitted(saved, &[], roster, owner).unwrap();
    let saved = analyze(serde_json::from_slice(&serde_json::to_vec(&shared).unwrap()).unwrap());

    // In the file that somebody else gets, the digests of originals and the names made of them are withheld as well.
    let copy = for_any_reader(|| serde_json::to_vec(&shared)).unwrap();
    let opened = analyze(SavedCopy::of(&copy).read(|| serde_json::from_slice(&copy)).unwrap());
    let sections =
        |report| for_any_reader(|| serde_json::to_value(culprit_workspace::reports::display(report))).unwrap();
    assert_eq!(sections(&opened)["sections"], sections(&saved)["sections"]);
    saved
}

/// A report that only its own engine has, as a client gets it.
fn displayed_own(report: &culprit_core::Report, engine: &str, id: &str) -> serde_json::Value {
    let wire = serde_json::to_value(culprit_workspace::reports::display(report)).unwrap();
    let mut named = wire["sections"].as_array().unwrap().iter().filter(|section| section["header"]["id"] == id);
    let section = named.next().unwrap();
    assert!(named.next().is_none(), "duplicate {id} section");
    assert_eq!((&section["kind"], &section["detail"]["engine"]), (&"engine".into(), &engine.into()));
    assert_eq!(section["detail"]["report"]["kind"], id);
    section["detail"]["report"]["body"].clone()
}

fn assert_same_section(shared: impl serde::Serialize, original: impl serde::Serialize) {
    assert_eq!(serde_json::to_value(shared).unwrap(), serde_json::to_value(original).unwrap());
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
    assert!(workspace.reports().history(other).unwrap().reports.is_empty());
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

    async fn open(&self, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        self.source.matches_request(request).unwrap();
        Ok(Box::new(self.clone()))
    }
}
#[async_trait]
impl CaptureSource<BuiltinCaptureFiles> for CapturedRows {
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
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        None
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
            selection: fixture_collection_selection(&source),
            budget: CollectionBudget::default(),
        };
        let capture_route =
            culprit_native_collector::collector::outbox::CaptureRoute { id: &route.id, generation: &route.generation };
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
            &CancellationToken::new(),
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
        let connections = self.issuer.workspace.connections();
        let selected = connections.select(&self.connection).unwrap();
        self.issuer
            .workspace
            .analyze_local_capture(
                &selected,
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
        cancellation: &'a CancellationToken,
    ) -> CompletedCaptureScanInput<'a> {
        CompletedCaptureScanInput {
            delivery,
            analysis: CompletedCaptureAnalysis::new(culprit_core::LocalCaptureAnalysisKind::Engine(
                culprit_core::EngineReportKind::Mssql(culprit_mssql::own_reports::MssqlReportKind::CompletedSpills),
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
    let read = culprit_mssql::facts::scan::cached_runtime(&report.snapshot).unwrap();
    assert!(matches!(read.origin, CachedRuntimeReadOrigin::Captured(_)));
    assert_eq!(read.description, *original.source());
    assert_eq!(read.captured_references().unwrap(), Some(vec![original.reference()]));
    let view = completed_spills(&report.sections).unwrap();
    assert_eq!(view.entries[0].observation.captured(), Some(&original.reference()));
    assert_eq!(view.entries[0].state, CompletedSpillState::RecordedSpills);
    assert_eq!(view.entries[0].metrics[0].text.as_deref(), Some("9007199254740993"));
    assert_eq!(view.context.observed_from, "2020-01-01T12:00:00Z");
    assert_ne!(view.context.observed_from, report.snapshot.taken_at);
    let retained = report.evidence.as_ref().unwrap().collected.as_deref().unwrap();
    assert_eq!(culprit_mssql::facts::scan::cached_runtime(retained), Some(read));
}

#[tokio::test]
async fn a_ready_original_capture_is_authenticated_before_one_normal_scan_and_survives_saved_report_replay() {
    let captured = Captured::new(false).await;
    let (_home, workspace, state) = captured.workspace(captured.batch(), SourceShutdown::Quiescent);
    let report = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
        workspace
            .scan_with_completed_capture(
                "shop",
                &options(),
                captured.input(&captured.outbox.delivery(), &CancellationToken::new()),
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
        assert!(culprit_mssql::facts::scan::cached_runtime(&selected.snapshot).is_none());
        assert!(completed_spills(&selected.sections).is_none());
    }
}

#[tokio::test]
async fn the_population_api_attaches_a_partial_native_population_once_without_copying_it_into_execution_groups() {
    let captured = Captured::new(true).await;
    let (_home, workspace, state) = captured.workspace(captured.batch(), SourceShutdown::Quiescent);
    let reports = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
        workspace
            .scan_populations_with_completed_capture(
                "shop",
                &options(),
                captured.input(&captured.outbox.delivery(), &CancellationToken::new()),
                operation,
            )
            .await
    })
    .await
    .unwrap();
    assert_captured(&reports.requested, &captured);
    let read = culprit_mssql::facts::scan::cached_runtime(&reports.requested.snapshot).unwrap();
    assert!(read.read_complete);
    assert_eq!(read.description.observation.snapshot().unwrap().sources[0].state, SourceState::Partial);
    let view = completed_spills(&reports.requested.sections).unwrap();
    assert!(view.read_complete);
    assert_eq!(view.sources[0].state, SourceState::Partial);
    assert_eq!(reports.populations.len(), 2);
    assert!(
        reports.populations.iter().all(|report| culprit_mssql::facts::scan::cached_runtime(&report.snapshot).is_none()
            && completed_spills(&report.sections).is_none())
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
    let report = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
        workspace
            .scan_with_completed_capture(
                "shop",
                &options(),
                captured.input(&captured.outbox.delivery(), &CancellationToken::new()),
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
        let error = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
            workspace
                .scan_with_completed_capture(
                    "shop",
                    &selected,
                    captured.input(&captured.outbox.delivery(), &CancellationToken::new()),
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
        assert!(workspace.reports().history("shop").unwrap().reports.is_empty(), "{change}");
        assert_eq!(state.active.load(Ordering::SeqCst), 0, "the original scan owner is settled before refusal");
    }
}

#[tokio::test]
async fn an_existing_requested_read_is_never_overwritten_even_by_the_same_authenticated_capture() {
    let captured = Captured::new(false).await;
    let existing = culprit_mssql::plan_cache::runtime::read::CachedRuntimeRead::from_capture(
        captured
            .outbox
            .delivery()
            .completed_snapshot(
                &captured.attempt,
                SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedRuntime)),
                CompletedCaptureBudget::default(),
                &CancellationToken::new(),
            )
            .await
            .unwrap()
            .into_operational_read()
            .unwrap()
            .into_read(),
    );
    let mut batch = captured.batch();
    culprit_mssql::facts::scan::set_cached_runtime(&mut batch.requested, Some(Box::new(existing))).unwrap();
    let (_home, workspace, state) = captured.workspace(batch, SourceShutdown::Quiescent);
    let error = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
        workspace
            .scan_with_completed_capture(
                "shop",
                &options(),
                captured.input(&captured.outbox.delivery(), &CancellationToken::new()),
                operation,
            )
            .await
    })
    .await
    .unwrap_err();
    assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Conflict)));
    assert!(workspace.reports().history("shop").unwrap().reports.is_empty());
    assert_eq!(state.active.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn cancellation_tampering_and_local_byte_refusal_cannot_construct_a_scan_provider() {
    for refusal in ["cancelled", "body", "manifest", "bytes"] {
        let captured = Captured::new(false).await;
        let (_home, workspace, state) = captured.workspace(captured.batch(), SourceShutdown::Quiescent);
        let cancellation = CancellationToken::new();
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
            attempt.manifest_sha256 = Some(digest(b"not-the-original-manifest").into());
        }
        let delivery = captured.outbox.delivery();
        let budget = if refusal == "bytes" {
            CompletedCaptureBudget { max_bytes: 1, ..Default::default() }
        } else {
            CompletedCaptureBudget::default()
        };
        let error = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
            workspace
                .scan_with_completed_capture(
                    "shop",
                    &options(),
                    CompletedCaptureScanInput {
                        delivery: &delivery,
                        analysis: CompletedCaptureAnalysis::new(culprit_core::LocalCaptureAnalysisKind::Engine(
                            culprit_core::EngineReportKind::Mssql(
                                culprit_mssql::own_reports::MssqlReportKind::CompletedSpills,
                            ),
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
        assert!(workspace.reports().history("shop").unwrap().reports.is_empty());
    }
}

#[tokio::test]
async fn unconfirmed_scan_shutdown_withholds_the_attached_original_and_all_report_populations() {
    let captured = Captured::new(false).await;
    let (_home, workspace, state) = captured.workspace(captured.batch(), SourceShutdown::Unconfirmed);
    let error = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
        workspace
            .scan_with_completed_capture(
                "shop",
                &options(),
                captured.input(&captured.outbox.delivery(), &CancellationToken::new()),
                operation,
            )
            .await
    })
    .await
    .unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
    assert_eq!(state.active.load(Ordering::SeqCst), 0);
    assert!(state.analyzed.lock().unwrap().is_empty());
    assert!(workspace.reports().history("shop").unwrap().reports.is_empty());
    assert!(workspace.collection_admission_status().await.unwrap().source_quiescence_required);
}

#[tokio::test]
async fn dropping_a_native_scan_future_preserves_existing_ownership_debt_and_never_attaches_or_persists() {
    let captured = Captured::new(false).await;
    let (_home, workspace, state) = captured.workspace(captured.batch(), SourceShutdown::Quiescent);
    state.block_snapshots.store(true, Ordering::SeqCst);
    let delivery = captured.outbox.delivery();
    let cancellation = CancellationToken::new();
    let selected_options = options();
    {
        let scanning = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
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
    assert!(workspace.reports().history("shop").unwrap().reports.is_empty());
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
    let report = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
        workspace.scan("shop", &options(), operation).await
    })
    .await
    .unwrap();
    assert!(culprit_mssql::facts::scan::cached_runtime(&report.snapshot).is_none());
    assert!(completed_spills(&report.sections).is_none());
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
    use culprit_mysql_knowledge::own_reports::MysqlReportKind;
    use culprit_native_collector::collector::analytical::test_support::{LocalCaptureFixture, SourceAcquisitionCase};

    use culprit_mssql::own_reports::MssqlReportKind;
    let own = |kind| ScanAttachment::own(culprit_core::EngineReportKind::Mysql(kind));
    // Bind each original to the correct saved id AND generation. Only its native engine is foreign.
    for (attachment, (source, rows)) in [
        (mssql_attachment(MssqlReportKind::TableMemory), table_memory_evidence(TableMemoryCase::Exact)),
        (
            mssql_attachment(MssqlReportKind::FullTextPopulations),
            full_text_population_evidence(FullTextPopulationCase::ALL[0]),
        ),
        (
            mssql_attachment(MssqlReportKind::TempdbMetadataMemory),
            tempdb_metadata_memory_evidence(TempdbMetadataMemoryCase::ALL[0]),
        ),
        (mssql_attachment(MssqlReportKind::MemoryClerks), memory_clerk_evidence(MemoryClerkCase::SharedInstance)),
        (
            mssql_attachment(MssqlReportKind::HyperscaleLogComponents),
            hyperscale_log_component_evidence_cases().remove(0),
        ),
        (own(MysqlReportKind::GroupReplication), group_replication_evidence(GroupReplicationCase::Queued)),
        (own(MysqlReportKind::Galera), galera_evidence(GaleraCase::Queued)),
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
        Some(culprit_native_collector::collector::outbox::CaptureRoute {
            id: binding.id,
            generation: binding.generation,
        }),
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

mod sections;
