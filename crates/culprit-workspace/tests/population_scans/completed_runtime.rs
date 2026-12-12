//! Synthetic native rows pass through the real capture, Outbox, scan and report owners; no database is contacted.
use super::*;
use culprit_admission::SourceGate;
use culprit_collector_host::capture;
use culprit_collector_host::capture::SourceFactory;
use culprit_collector_host::outbox::CompletedCaptureBudget;
use culprit_collector_host::outbox::Outbox;
use culprit_collector_host::outbox::OutboxDelivery;
use culprit_core::engine_ids;
use culprit_core::evidence::test_support::cached_runtime_evidence_cases;
use culprit_core::telemetry::MssqlDataset;
use culprit_core::{CompletedSpillState, DatabaseLocation, SourceState, telemetry::*};
use culprit_read::cancellation::CollectionCancellation;
use culprit_workspace::{
    CompletedCaptureAnalysis, CompletedCaptureScanInput, LocalCaptureAnalysisKind, LocalCaptureRequest,
    LocalCaptureRoute, LocalCapturedAnalysis, OutboxCaptureReader,
};

mod database_performance_counters;
mod full_text_populations;
mod hyperscale_log_components;
mod memory_clerks;
mod source_overhead;
mod table_memory;
mod tempdb_metadata_memory;

fn mysql_snapshots() -> PopulationSnapshots {
    snapshots_from(include_str!("../../../../fixtures/mysql-demo.json"))
}

/// Use a valid second saved row so an unknown connection cannot stand in for a provenance refusal.
async fn assert_mssql_capture_cannot_move(workspace: &Workspace, captured: culprit_workspace::CapturedEvidenceInput) {
    let other = "another-connection";
    workspace.add_connection_in(crate::observed::fixture_reader(other, &engine_ids::MSSQL)).unwrap();
    let error = crate::observed::run(workspace, culprit_core::ProviderReadKind::Scan, async |operation| {
        workspace.scan_with_captured_evidence(other, &options(), None, captured, operation).await
    })
    .await
    .unwrap_err();
    assert_eq!(error.detail, Some(culprit_core::ErrorDetail::Delivery(DeliveryProblem::InvalidContract)));
    assert!(workspace.report_history(other).unwrap().is_empty());
}

fn local_capture_fixture_route(id: &str) -> culprit_workspace::LocalCaptureRoute<'_> {
    culprit_workspace::LocalCaptureRoute {
        id,
        generation: culprit_collector_host::analytical::test_support::FIXTURE_ROUTE_GENERATION,
    }
}

#[derive(Clone)]
struct CapturedRows {
    roster: Arc<culprit_core::Roster>,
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

struct Captured {
    _home: tempfile::TempDir,
    authority: Workspace,
    roster: Arc<culprit_core::Roster>,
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
        let home = tempfile::tempdir().unwrap();
        let roster = Arc::new(culprit_portable_roster::builtin_roster());
        let authority = Workspace::open_in(home.path(), roster.clone());
        authority.add_connection_in(crate::observed::fixture_reader(connection, &source.target.engine())).unwrap();
        let route = culprit_workspace::store::Store::new(authority.paths()).get(connection).unwrap();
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
            culprit_collector_host::outbox::CaptureRoute { id: &route.id, generation: &route.generation };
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
            authority,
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

    async fn analyze(&self, analysis: LocalCaptureAnalysisKind) -> LocalCapturedAnalysis {
        let reader = OutboxCaptureReader::delivery(
            self.outbox.delivery(),
            CompletedCaptureBudget::default(),
            self.roster.clone(),
        )
        .unwrap();
        let guard = culprit_core::limits::OperationGuard::new(std::time::Duration::from_secs(5)).unwrap();
        self.authority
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
    let view = report.completed_spills.as_deref().unwrap();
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
    let (_home, workspace, state) = workspace(captured.batch(), SourceShutdown::Quiescent);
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
    let reopened = workspace.report_at("shop", &report.snapshot.id).unwrap();
    assert_captured(&reopened, &captured);
    assert_eq!(state.acquisitions.load(Ordering::SeqCst), 1, "replay opens no source");
    for population in ["1", "7"] {
        let selected =
            workspace.latest_population_report("shop", None, Some(&NativeIdentity::new(population))).unwrap().unwrap();
        assert!(culprit_core::facts::mssql::cached_runtime(&selected.snapshot).is_none());
        assert!(selected.completed_spills.is_none());
    }
}

#[tokio::test]
async fn the_population_api_attaches_a_partial_native_population_once_without_copying_it_into_execution_groups() {
    let captured = Captured::new(true).await;
    let (_home, workspace, state) = workspace(captured.batch(), SourceShutdown::Quiescent);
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
    let view = reports.requested.completed_spills.as_deref().unwrap();
    assert!(view.read_complete);
    assert_eq!(view.sources[0].state, SourceState::Partial);
    assert_eq!(reports.populations.len(), 2);
    assert!(
        reports.populations.iter().all(|report| culprit_core::facts::mssql::cached_runtime(&report.snapshot).is_none()
            && report.completed_spills.is_none())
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
    let (_home, workspace, _) = workspace(batch, SourceShutdown::Quiescent);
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
        let (_home, workspace, state) = workspace(batch, SourceShutdown::Quiescent);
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
            let expected = culprit_core::Error::invalid(culprit_core::t!("collection.invalid_source"));
            assert_eq!(error.code, expected.code, "{change}");
            assert_eq!(error.message, expected.message, "{change}");
        } else {
            assert_eq!(
                error.detail,
                Some(culprit_core::ErrorDetail::Delivery(DeliveryProblem::InvalidContract)),
                "{change}"
            );
        }
        assert!(workspace.report_history("shop").unwrap().is_empty(), "{change}");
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
    let (_home, workspace, state) = workspace(batch, SourceShutdown::Quiescent);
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
    assert_eq!(error.detail, Some(culprit_core::ErrorDetail::Delivery(DeliveryProblem::Conflict)));
    assert!(workspace.report_history("shop").unwrap().is_empty());
    assert_eq!(state.active.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn cancellation_tampering_and_local_byte_refusal_cannot_construct_a_scan_provider() {
    for refusal in ["cancelled", "body", "manifest", "bytes"] {
        let captured = Captured::new(false).await;
        let (_home, workspace, state) = workspace(captured.batch(), SourceShutdown::Quiescent);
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
        assert!(workspace.report_history("shop").unwrap().is_empty());
    }
}

#[tokio::test]
async fn unconfirmed_scan_shutdown_withholds_the_attached_original_and_all_report_populations() {
    let captured = Captured::new(false).await;
    let (_home, workspace, state) = workspace(captured.batch(), SourceShutdown::Unconfirmed);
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
    assert!(workspace.report_history("shop").unwrap().is_empty());
    assert!(workspace.collection_admission_status().await.unwrap().source_quiescence_required);
}

#[tokio::test]
async fn dropping_a_native_scan_future_preserves_existing_ownership_debt_and_never_attaches_or_persists() {
    let captured = Captured::new(false).await;
    let (_home, workspace, state) = workspace(captured.batch(), SourceShutdown::Quiescent);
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
    assert!(workspace.report_history("shop").unwrap().is_empty());
    assert!(
        workspace.collection_admission_status().await.unwrap().source_quiescence_required,
        "dropping a scan is not proof of native shutdown"
    );
}

#[tokio::test]
async fn ordinary_scans_do_not_read_or_attach_existing_local_captures() {
    let captured = Captured::new(false).await;
    let (_home, workspace, state) = workspace(captured.batch(), SourceShutdown::Quiescent);
    std::fs::write(captured.body(), b"not an exported record\n").unwrap();
    let report = crate::observed::run(&workspace, culprit_core::ProviderReadKind::Scan, async |operation| {
        workspace.scan("shop", &options(), operation).await
    })
    .await
    .unwrap();
    assert!(culprit_core::facts::mssql::cached_runtime(&report.snapshot).is_none());
    assert!(report.completed_spills.is_none());
    assert_eq!(state.acquisitions.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn captured_evidence_rejects_unadmitted_or_mismatched_engine_before_opening_provider() {
    use culprit_collector_host::analytical::test_support::{LocalCaptureFixture, SourceAcquisitionCase};
    use culprit_core::evidence::test_support::{
        FullTextPopulationCase, GaleraCase, GroupReplicationCase, MemoryClerkCase, TableMemoryCase,
        TempdbMetadataMemoryCase, full_text_population_evidence, galera_evidence, group_replication_evidence,
        hyperscale_log_component_evidence_cases, memory_clerk_evidence, table_memory_evidence,
        tempdb_metadata_memory_evidence,
    };
    use culprit_core::limits::OperationGuard;
    use culprit_core::local_capture_analysis::{MssqlCaptureAnalysis, MysqlCaptureAnalysis};
    use culprit_workspace::{CapturedEvidenceInput, LocalCaptureReader};

    let analyze_snapshot =
        |source: CollectionDescription, rows: Vec<TelemetryRecord>, kind: LocalCaptureAnalysisKind| async move {
            let captured = Captured::from_source("shop", source, rows).await;
            let LocalCapturedAnalysis::Snapshot(analysis) = captured.analyze(kind).await else {
                panic!("expected snapshot analysis for {kind:?}");
            };
            analysis
        };

    // MSSQL captures sent to a MySQL-only workspace (both unadmitted in roster and mismatched with route engine).
    let (tm_src, tm_rows) = table_memory_evidence(TableMemoryCase::Exact);
    let tm =
        analyze_snapshot(tm_src, tm_rows, LocalCaptureAnalysisKind::Mssql(MssqlCaptureAnalysis::TableMemory)).await;

    let (ft_src, ft_rows) = full_text_population_evidence(FullTextPopulationCase::ALL[0]);
    let ft =
        analyze_snapshot(ft_src, ft_rows, LocalCaptureAnalysisKind::Mssql(MssqlCaptureAnalysis::FullTextPopulations))
            .await;

    let (td_src, td_rows) = tempdb_metadata_memory_evidence(TempdbMetadataMemoryCase::ALL[0]);
    let td =
        analyze_snapshot(td_src, td_rows, LocalCaptureAnalysisKind::Mssql(MssqlCaptureAnalysis::TempdbMetadataMemory))
            .await;

    let (mc_src, mc_rows) = memory_clerk_evidence(MemoryClerkCase::SharedInstance);
    let mc_captured = Captured::from_source("shop", mc_src, mc_rows).await;
    let LocalCapturedAnalysis::Mssql(culprit_workspace::MssqlCapturedAnalysis::MemoryClerks(mc)) =
        mc_captured.analyze(LocalCaptureAnalysisKind::Mssql(MssqlCaptureAnalysis::MemoryClerks)).await
    else {
        panic!("expected memory clerks");
    };

    let (hs_src, hs_rows) = hyperscale_log_component_evidence_cases().remove(0);
    let hs_captured = Captured::from_source("shop", hs_src, hs_rows).await;
    let LocalCapturedAnalysis::Mssql(culprit_workspace::MssqlCapturedAnalysis::HyperscaleLogComponents(hs)) =
        hs_captured.analyze(LocalCaptureAnalysisKind::Mssql(MssqlCaptureAnalysis::HyperscaleLogComponents)).await
    else {
        panic!("expected hyperscale log components");
    };

    let so_fixture = LocalCaptureFixture::source_acquisition_for("shop", SourceAcquisitionCase::Complete).await;
    let so_reader = OutboxCaptureReader::delivery(
        so_fixture.outbox.as_ref().unwrap().delivery(),
        Default::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let so_guard = OperationGuard::new(so_reader.timeout()).unwrap();
    let LocalCapturedAnalysis::SourceOverhead(so) = so_reader
        .analyze(LocalCaptureRequest {
            route: Some(local_capture_fixture_route("shop")),
            connection: "shop",
            observation_id: &so_fixture.manifest.capture.observation_id,
            analysis: LocalCaptureAnalysisKind::SourceOverhead,
            operation: so_guard.handle(),
        })
        .await
        .unwrap()
    else {
        panic!("expected source overhead");
    };

    let mssql_cases: [(&str, CapturedEvidenceInput); 6] = [
        ("table_memory", CapturedEvidenceInput::TableMemory(tm)),
        ("full_text_populations", CapturedEvidenceInput::FullTextPopulations(ft)),
        ("tempdb_metadata_memory", CapturedEvidenceInput::TempdbMetadataMemory(td)),
        ("memory_clerks", CapturedEvidenceInput::MemoryClerks(mc)),
        ("hyperscale_log_components", CapturedEvidenceInput::HyperscaleLogComponents(hs)),
        ("source_overhead", CapturedEvidenceInput::SourceOverhead(*so)),
    ];
    for (label, input) in mssql_cases {
        let (_home, workspace, state) = workspace(mysql_snapshots(), SourceShutdown::Quiescent);
        let result = crate::observed::run(&workspace, culprit_core::ProviderReadKind::Scan, async |operation| {
            workspace.scan_with_captured_evidence("shop", &options(), None, input, operation).await
        })
        .await;
        assert!(result.is_err(), "{label}: unadmitted MSSQL capture must be rejected on MySQL workspace");
        assert_eq!(state.factories.load(Ordering::SeqCst), 0, "{label}: rejected capture must not open provider");
    }

    // MySQL captures sent to an MSSQL-only workspace.
    let (gr_src, gr_rows) = group_replication_evidence(GroupReplicationCase::Queued);
    let gr = analyze_snapshot(gr_src, gr_rows, LocalCaptureAnalysisKind::Mysql(MysqlCaptureAnalysis::GroupReplication))
        .await;

    let (ga_src, ga_rows) = galera_evidence(GaleraCase::Queued);
    let ga = analyze_snapshot(ga_src, ga_rows, LocalCaptureAnalysisKind::Mysql(MysqlCaptureAnalysis::Galera)).await;

    for (label, input) in [
        ("group_replication", CapturedEvidenceInput::GroupReplication(gr)),
        ("galera", CapturedEvidenceInput::Galera(ga)),
    ] {
        let (_home, workspace, state) = workspace(snapshots(), SourceShutdown::Quiescent);
        let result = crate::observed::run(&workspace, culprit_core::ProviderReadKind::Scan, async |operation| {
            workspace.scan_with_captured_evidence("shop", &options(), None, input, operation).await
        })
        .await;
        assert!(result.is_err(), "{label}: unadmitted MySQL capture must be rejected on MSSQL workspace");
        assert_eq!(state.factories.load(Ordering::SeqCst), 0, "{label}: rejected capture must not open provider");
    }
}

mod group_replication;

mod galera;

mod managed_instance_resources;

mod index_configuration;

mod indexed_views;

mod process_cpu;
