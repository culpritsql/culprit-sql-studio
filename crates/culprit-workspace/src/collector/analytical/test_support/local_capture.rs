//! One real capture owner for local-original consumer conformance. It does not contact a database.
use crate::capture_fixtures::{
    activity::activity_evidence_cases,
    backup_history::{BackupHistoryCase, backup_history_evidence},
    cdc::{CdcCase, cdc_evidence},
    change_feed::{ChangeFeedCase, change_feed_evidence},
    columnstore_rowgroups::{ColumnstoreRowgroupCase, columnstore_rowgroup_evidence},
    completed_spills::completed_spill_evidence_cases,
    configured_log_rates::configured_log_rate_evidence_cases,
    connection_outcomes::connection_outcome_evidence_cases,
    current_request_work::current_request_work_evidence_cases,
    database_properties::{DatabasePropertiesCase, database_properties_evidence},
    full_text_populations::{FullTextPopulationCase, full_text_population_evidence},
    galera::{GaleraCase, galera_evidence},
    group_replication::{GroupReplicationCase, group_replication_evidence},
    index_configuration::{IndexConfigurationCase, index_configuration_evidence},
    indexed_views::{IndexedViewsCase, indexed_views_evidence},
    instance_resources::schedulers::{SchedulerCase, instance_resource_scheduler_evidence},
    jobs::{JobsCase, jobs_evidence},
    maintenance_progress::maintenance_progress_evidence_cases,
    page_server_reads::page_server_read_evidence_cases,
    performance_counters::{PerformanceCounterCase, performance_counter_evidence},
    pool_settings::{PoolSettingsCase, pool_settings_evidence},
    query_compilation_evidence,
    replication::{ReplicationCase, replication_evidence},
    request_memory::request_memory_evidence_cases,
    source_overhead::native_source_overhead_read_metrics,
    statement_work::statement_work_evidence_cases,
    storage::{StorageCase, storage_evidence},
    suspect_pages::{SuspectPageHistoryCase, suspect_page_history_evidence},
    table_full_text::{TableFullTextCase, table_full_text_evidence},
    table_memory::{TableMemoryCase, table_memory_evidence},
    table_temporal::{TableTemporalCase, table_temporal_evidence},
    task_space::task_space_evidence_cases,
    tempdb_metadata_memory::{TempdbMetadataMemoryCase, tempdb_metadata_memory_evidence},
    wait_counters::{PoolWaitCounterCase, pool_wait_counter_evidence},
};
use crate::collector::capture;
use crate::collector::capture::SourceFactory;
use crate::collector::outbox::Outbox;
use culprit_core::telemetry::*;
use culprit_read::cancellation::CollectionCancellation;
use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

/// A synthetic saved route for the shared offline originals. Each test can supply a real saved route instead.
pub const FIXTURE_ROUTE_GENERATION: &str = "185da8315d3f53df590a4175edb59a52-0000000000000001";

pub fn fixture_capture_route(id: &str) -> crate::collector::outbox::CaptureRoute<'_> {
    crate::collector::outbox::CaptureRoute { id, generation: FIXTURE_ROUTE_GENERATION }
}

/// The source closes before this fixture exposes a durable result; retaining the fixture retains its temporary files.
pub struct LocalCaptureFixture {
    pub outbox: Option<Outbox>,
    pub directory: PathBuf,
    pub capture_directory: PathBuf,
    pub manifest: CollectionManifest,
    _temporary: tempfile::TempDir,
}

/// Selector names are conformance inputs, not provider selection or native schema interpretation.
pub struct LocalSnapshotCase {
    pub analysis: &'static str,
    pub source: CollectionDescription,
    pub records: Vec<TelemetryRecord>,
}
pub fn local_snapshot_evidence_cases() -> Vec<LocalSnapshotCase> {
    let case = |analysis, (source, records)| LocalSnapshotCase { analysis, source, records };
    vec![
        case(
            "performance_counters",
            crate::capture_fixtures::performance_counters::performance_counter_evidence(
                crate::capture_fixtures::performance_counters::PerformanceCounterCase::Exact,
            ),
        ),
        case(
            "tempdb_metadata_memory",
            crate::capture_fixtures::tempdb_metadata_memory::tempdb_metadata_memory_evidence(
                crate::capture_fixtures::tempdb_metadata_memory::TempdbMetadataMemoryCase::Reserved,
            ),
        ),
        case(
            "table_memory",
            crate::capture_fixtures::table_memory::table_memory_evidence(
                crate::capture_fixtures::table_memory::TableMemoryCase::Exact,
            ),
        ),
        case(
            "full_text_populations",
            crate::capture_fixtures::full_text_populations::full_text_population_evidence(
                crate::capture_fixtures::full_text_populations::FullTextPopulationCase::Processing,
            ),
        ),
        case(
            "instance_resources",
            crate::capture_fixtures::instance_resources::schedulers::instance_resource_scheduler_evidence(
                crate::capture_fixtures::instance_resources::schedulers::SchedulerCase::Exact,
            ),
        ),
        case(
            "database_properties",
            crate::capture_fixtures::database_properties::database_properties_evidence(
                crate::capture_fixtures::database_properties::DatabasePropertiesCase::Exact,
            ),
        ),
        case(
            "table_full_text",
            crate::capture_fixtures::table_full_text::table_full_text_evidence(
                crate::capture_fixtures::table_full_text::TableFullTextCase::Enabled,
            ),
        ),
        case(
            "table_temporal",
            crate::capture_fixtures::table_temporal::table_temporal_evidence(
                crate::capture_fixtures::table_temporal::TableTemporalCase::SystemVersioned,
            ),
        ),
        case(
            "index_configuration",
            crate::capture_fixtures::index_configuration::index_configuration_evidence(
                crate::capture_fixtures::index_configuration::IndexConfigurationCase::Mixed,
            ),
        ),
        case(
            "indexed_views",
            crate::capture_fixtures::indexed_views::indexed_views_evidence(
                crate::capture_fixtures::indexed_views::IndexedViewsCase::Present,
            ),
        ),
        case("compilation", crate::capture_fixtures::query_compilation_evidence()),
        case(
            "configured_log_rates",
            crate::capture_fixtures::configured_log_rates::configured_log_rate_evidence_cases().remove(0),
        ),
        case(
            "connection_outcomes",
            crate::capture_fixtures::connection_outcomes::connection_outcome_evidence_cases().remove(0),
        ),
        case("jobs", crate::capture_fixtures::jobs::jobs_evidence(crate::capture_fixtures::jobs::JobsCase::Failed)),
        case(
            "cdc",
            crate::capture_fixtures::cdc::cdc_evidence(crate::capture_fixtures::cdc::CdcCase::ErrorAndProgress),
        ),
        case(
            "change_feed",
            crate::capture_fixtures::change_feed::change_feed_evidence(
                crate::capture_fixtures::change_feed::ChangeFeedCase::ProgressAndError,
            ),
        ),
        case(
            "columnstore_rowgroups",
            crate::capture_fixtures::columnstore_rowgroups::columnstore_rowgroup_evidence(
                crate::capture_fixtures::columnstore_rowgroups::ColumnstoreRowgroupCase::States,
            ),
        ),
        case(
            "suspect_pages",
            crate::capture_fixtures::suspect_pages::suspect_page_history_evidence(
                crate::capture_fixtures::suspect_pages::SuspectPageHistoryCase::RepairedOnly,
            ),
        ),
        case(
            "backup_history",
            crate::capture_fixtures::backup_history::backup_history_evidence(
                crate::capture_fixtures::backup_history::BackupHistoryCase::MultipleRecords,
            ),
        ),
        case("request_memory", crate::capture_fixtures::request_memory::request_memory_evidence_cases().remove(0)),
        case("task_space", crate::capture_fixtures::task_space::task_space_evidence_cases().remove(0)),
        case(
            "current_request_work",
            crate::capture_fixtures::current_request_work::current_request_work_evidence_cases().remove(0),
        ),
        case("statement_work", crate::capture_fixtures::statement_work::statement_work_evidence_cases().remove(0)),
        case(
            "maintenance_progress",
            crate::capture_fixtures::maintenance_progress::maintenance_progress_evidence_cases().remove(0),
        ),
        case(
            "completed_spills",
            crate::capture_fixtures::completed_spills::completed_spill_evidence_cases()
                .into_iter()
                .find(|case| case.name == "recorded_spills")
                .unwrap()
                .runtime,
        ),
        case(
            "storage",
            crate::capture_fixtures::storage::storage_evidence(crate::capture_fixtures::storage::StorageCase::Exact),
        ),
        case(
            "pool_settings",
            crate::capture_fixtures::pool_settings::pool_settings_evidence(
                crate::capture_fixtures::pool_settings::PoolSettingsCase::Exact,
            ),
        ),
        case(
            "wait_counters",
            crate::capture_fixtures::wait_counters::pool_wait_counter_evidence(
                crate::capture_fixtures::wait_counters::PoolWaitCounterCase::GeneralPurpose,
            ),
        ),
        case(
            "replication",
            crate::capture_fixtures::replication::replication_evidence(
                crate::capture_fixtures::replication::ReplicationCase::MssqlHyperscale,
            ),
        ),
        case(
            "group_replication",
            crate::capture_fixtures::group_replication::group_replication_evidence(
                crate::capture_fixtures::group_replication::GroupReplicationCase::Queued,
            ),
        ),
        case(
            "galera",
            crate::capture_fixtures::galera::galera_evidence(crate::capture_fixtures::galera::GaleraCase::Queued),
        ),
    ]
}
/// These modes exercise real local manifest settlement, never native database behavior or cost.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SourceAcquisitionCase {
    Complete,
    Failed,
    Unconfirmed,
}
impl LocalCaptureFixture {
    pub async fn source_acquisition(case: SourceAcquisitionCase) -> Self {
        Self::source_acquisition_for("local-evidence", case).await
    }
    pub async fn source_acquisition_for(connection: &str, case: SourceAcquisitionCase) -> Self {
        Self::source_acquisition_on(connection, case, Some(fixture_capture_route(connection))).await
    }

    pub async fn source_acquisition_on(
        connection: &str,
        case: SourceAcquisitionCase,
        route: Option<crate::collector::outbox::CaptureRoute<'_>>,
    ) -> Self {
        let source = crate::capture_fixtures::page_server_reads::page_server_read_evidence_cases().remove(0).source;
        let records = vec![];
        let temporary = tempfile::tempdir().unwrap();
        let directory = temporary.path().join("outbox");
        let mut outbox =
            Outbox::create(crate::collector::capture::test_capture_admission(), &directory, OutboxLimits::default())
                .unwrap();
        let selection = selection(&source);
        // This metadata-only fixture uses the same capture/lease/close owner as every ordinary local corpus.
        let (capture_directory, manifest) = collect_original_mode(
            &mut outbox,
            source,
            records,
            selection,
            if case == SourceAcquisitionCase::Unconfirmed {
                SourceShutdown::Unconfirmed
            } else {
                SourceShutdown::Quiescent
            },
            Some(case),
            (connection, route),
        )
        .await;
        Self { outbox: Some(outbox), directory, capture_directory, manifest, _temporary: temporary }
    }

    pub async fn query_history(source: CollectionDescription, records: Vec<TelemetryRecord>) -> Self {
        assert!(source.query_history().is_some());
        Self::with_shutdown(source, records, SourceShutdown::Quiescent).await
    }

    pub async fn snapshot(source: CollectionDescription, records: Vec<TelemetryRecord>) -> Self {
        assert!(source.observation.snapshot().is_some());
        Self::with_shutdown(source, records, SourceShutdown::Quiescent).await
    }

    pub async fn activity(source: CollectionDescription, records: Vec<TelemetryRecord>) -> Self {
        assert!(source.observation.activity().is_some());
        Self::with_shutdown(source, records, SourceShutdown::Quiescent).await
    }

    pub async fn with_shutdown(
        source: CollectionDescription,
        records: Vec<TelemetryRecord>,
        shutdown: SourceShutdown,
    ) -> Self {
        Self::capture_with_synthesis(source, records, shutdown, None).await
    }

    /// Install the normal pure analyzer before any native fixture reservation. No source behavior changes.
    pub async fn with_automatic_synthesis(
        source: CollectionDescription,
        records: Vec<TelemetryRecord>,
        automatic: &crate::collector::synthesis::AutomaticSynthesis,
    ) -> Self {
        Self::capture_with_synthesis(source, records, SourceShutdown::Quiescent, Some(automatic)).await
    }

    async fn capture_with_synthesis(
        source: CollectionDescription,
        records: Vec<TelemetryRecord>,
        shutdown: SourceShutdown,
        automatic: Option<&crate::collector::synthesis::AutomaticSynthesis>,
    ) -> Self {
        Self::capture_on(
            source,
            records,
            shutdown,
            automatic,
            fixture_capture_route("local-evidence"),
            fixture_capture_route("local-evidence"),
        )
        .await
    }

    pub async fn with_shutdown_on(
        source: CollectionDescription,
        records: Vec<TelemetryRecord>,
        shutdown: SourceShutdown,
        route: crate::collector::outbox::CaptureRoute<'_>,
    ) -> Self {
        Self::capture_on(source, records, shutdown, None, route, route).await
    }

    #[cfg(test)]
    pub(crate) async fn activity_with_bound_parent(
        source: CollectionDescription,
        rows: Vec<TelemetryRecord>,
        child: crate::collector::outbox::CaptureRoute<'_>,
        parent: crate::collector::outbox::CaptureRoute<'_>,
    ) -> Self {
        Self::capture_on(source, rows, SourceShutdown::Quiescent, None, child, parent).await
    }

    async fn capture_on(
        mut source: CollectionDescription,
        records: Vec<TelemetryRecord>,
        shutdown: SourceShutdown,
        automatic: Option<&crate::collector::synthesis::AutomaticSynthesis>,
        route: crate::collector::outbox::CaptureRoute<'_>,
        parent_route: crate::collector::outbox::CaptureRoute<'_>,
    ) -> Self {
        let temporary = tempfile::tempdir().unwrap();
        let directory = temporary.path().join("outbox");
        let mut outbox =
            Outbox::create(crate::collector::capture::test_capture_admission(), &directory, OutboxLimits::default())
                .unwrap();
        if let Some(automatic) = automatic {
            let operation = culprit_model::limits::OperationGuard::new(
                crate::collector::outbox::CompletedCaptureBudget::default().timeout,
            )
            .unwrap();
            outbox.register_automatic_synthesis(automatic, operation.handle(), ()).await.unwrap();
        }
        retain_focused_parent_on(&mut outbox, &mut source, parent_route).await;
        let selection = selection(&source);
        let (capture_directory, manifest) = collect_original_mode(
            &mut outbox,
            source,
            records,
            selection,
            shutdown,
            None,
            ("local-evidence", Some(route)),
        )
        .await;
        Self { outbox: Some(outbox), directory, capture_directory, manifest, _temporary: temporary }
    }

    pub fn original_reference(&self) -> DiagnosticCaptureRef {
        DiagnosticCaptureRef {
            capture: self.manifest.capture.clone(),
            manifest_sha256: digest(&std::fs::read(self.capture_directory.join("manifest.json")).unwrap()),
            source_scope_id: self.manifest.description.as_ref().unwrap().captured_range().unwrap().scope_id,
        }
    }
    /// Add another genuine sealed fixture original through the same capture/close owner and journal.
    pub async fn append_original(
        &mut self,
        mut source: CollectionDescription,
        records: Vec<TelemetryRecord>,
    ) -> DiagnosticCaptureRef {
        let outbox = self.outbox.as_mut().unwrap();
        retain_focused_parent(outbox, &mut source).await;
        let selected = selection(&source);
        let collection = source.observation.collection();
        let (directory, manifest) =
            Box::pin(collect_original(outbox, source, records, selected, SourceShutdown::Quiescent)).await;
        assert_eq!(
            manifest.status,
            CollectionStatus::Complete,
            "appended {collection:?}: integrity={}, queries={:?}, plans={:?}, unavailable_payloads={}",
            manifest.references.integrity_complete,
            manifest.references.queries,
            manifest.references.plans,
            manifest.references.unavailable_payloads
        );
        self.capture_directory = directory;
        self.manifest = manifest;
        self.original_reference()
    }

    pub fn original_bytes(&self) -> u64 {
        std::fs::metadata(self.capture_directory.join("manifest.json")).unwrap().len()
            + self.manifest.files.iter().map(|file| u64::from(file.bytes)).sum::<u64>()
    }
}

fn selection(source: &CollectionDescription) -> CollectionSelection {
    if let Some((_, header, result)) = source.observation.metadata_lock_context() {
        return CollectionSelection::SourceRead {
            focus: Box::new(SourceReadFocus::for_metadata_lock_request(result.request.focus.clone()).unwrap()),
            execution: Box::new(
                SourceReadExecutionScope::from_context(
                    SourceReadQuestion::Mysql(MysqlQuestion::MetadataLockContext),
                    &header.execution,
                )
                .unwrap(),
            ),
        };
    }
    if let Some((_, result)) = source.observation.focused_blocking_result() {
        return CollectionSelection::focused_blocking(Box::new(result.focus.clone()));
    }
    if let Some((_, result)) = source.observation.focused_request_memory_result() {
        return CollectionSelection::focused_request_snapshot(
            SnapshotDataset::Mssql(MssqlDataset::CurrentRequestMemory),
            Box::new(result.focus.clone()),
        );
    }
    if let Some((_, result)) = source.observation.maintenance_progress_result() {
        return CollectionSelection::focused_request_snapshot(
            SnapshotDataset::MaintenanceProgress,
            result.focus.clone().expect("focused native maintenance fixture"),
        );
    }
    if let Some((_, _, result)) = source.observation.current_request_work_result() {
        return CollectionSelection::focused_request_snapshot(
            SnapshotDataset::CurrentRequestWork,
            result.focus.clone().expect("focused native current-work fixture"),
        );
    }
    match &source.observation {
        SourceObservation::SampleHistory {
            scope:
                Some(culprit_core::facts::EngineFact::Mssql(
                    culprit_core::facts::MssqlFact::MssqlManagedInstanceResourcesScope(history),
                )),
            ..
        } => CollectionSelection::ResourceHistory { from: history.from.clone(), until: history.until.clone() },
        SourceObservation::Snapshot {
            header: None,
            scope:
                Some(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::MssqlPoolSettingsScope {
                    ..
                })),
            ..
        } => culprit_core::facts::mssql::resource_pool_settings_selection(),
        SourceObservation::Activity { header: None, scope: None, .. } => CollectionSelection::plain_activity(),
        SourceObservation::Snapshot {
            header: None,
            scope:
                Some(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::TableMemoryScope {
                    target,
                    ..
                })),
            ..
        } => culprit_core::facts::mssql::table_memory_selection(target.clone()),
        SourceObservation::Snapshot {
            header: None,
            scope:
                Some(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::FullTextPopulationsScope {
                    target,
                    ..
                })),
            ..
        } => culprit_core::facts::mssql::full_text_populations_selection(target.clone()),
        SourceObservation::Snapshot {
            header: None,
            scope:
                Some(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::ColumnstoreRowgroupsScope {
                    target,
                    ..
                })),
            ..
        } => culprit_core::facts::mssql::columnstore_rowgroups_selection(target.clone()),
        SourceObservation::QueryHistory(history) => CollectionSelection::QueryHistory {
            from: history.interval.from.clone(),
            until: history.interval.until.clone(),
        },
        observation if observation.snapshot().is_some() => {
            CollectionSelection::plain_snapshot(observation.snapshot().unwrap().dataset)
        }
        _ => panic!("local fixture requires an original history, Activity or snapshot read"),
    }
}
async fn collect_original(
    outbox: &mut Outbox,
    source: CollectionDescription,
    records: Vec<TelemetryRecord>,
    selection: CollectionSelection,
    shutdown: SourceShutdown,
) -> (PathBuf, CollectionManifest) {
    collect_original_mode(
        outbox,
        source,
        records,
        selection,
        shutdown,
        None,
        ("local-evidence", Some(fixture_capture_route("local-evidence"))),
    )
    .await
}
async fn collect_original_mode(
    outbox: &mut Outbox,
    source: CollectionDescription,
    records: Vec<TelemetryRecord>,
    selection: CollectionSelection,
    shutdown: SourceShutdown,
    acquisition: Option<SourceAcquisitionCase>,
    (connection, route): (&str, Option<crate::collector::outbox::CaptureRoute<'_>>),
) -> (PathBuf, CollectionManifest) {
    let request = CollectionRequest {
        subject: match &source.target {
            CollectionTarget::ConfiguredConnection(_) => panic!("native fixture cannot represent collector control"),
            CollectionTarget::Database(_) => CollectionSubject::Database,
            CollectionTarget::Shared(resource) => CollectionSubject::Shared { resource: resource.clone() },
        },
        selection,
        budget: CollectionBudget::default(),
    };
    let closed = Arc::new(AtomicBool::new(false));
    let factory = OriginalSource { source, records, shutdown, closed: closed.clone(), acquisition };
    let mut lease = match route {
        Some(route) => outbox.reserve_saved(connection, &request, route).await,
        None => outbox.reserve(connection, &request).await,
    }
    .unwrap();
    let capture_directory = lease.directory().to_owned();
    let result = capture::collect(
        &culprit_admission::SourceGate::default(),
        &factory,
        request,
        &capture_directory,
        lease.identity().clone(),
        &CollectionCancellation::default(),
        Some(&mut lease),
    )
    .await;
    assert!(closed.load(Ordering::SeqCst));
    if acquisition == Some(SourceAcquisitionCase::Failed) {
        assert_eq!(result.unwrap_err().code, culprit_model::ErrorCode::PermissionDenied);
    } else {
        result.unwrap();
    }
    lease.finish().await.unwrap();
    let manifest = Outbox::inspect_manifest(
        outbox_path(&capture_directory),
        capture_directory.file_name().unwrap().to_str().unwrap(),
    )
    .await
    .unwrap()
    .unwrap();
    (capture_directory, manifest)
}

/// Controlled focused rows acquire their real prerequisite before the selected capture is sealed. This is a
/// local ownership fixture, not native execution/cost qualification or a replacement source of actor identity.
async fn retain_focused_parent(outbox: &mut Outbox, source: &mut CollectionDescription) {
    retain_focused_parent_on(outbox, source, fixture_capture_route("local-evidence")).await
}

async fn retain_focused_parent_on(
    outbox: &mut Outbox,
    source: &mut CollectionDescription,
    route: crate::collector::outbox::CaptureRoute<'_>,
) {
    let focus = match &mut source.observation {
        SourceObservation::Activity { header: Some(ActivityCaptureHeader::FocusedBlocking { result }), .. } => {
            &mut result.focus
        }
        SourceObservation::Activity {
            header: Some(ActivityCaptureHeader::SourceRead(_)),
            scope:
                Some(culprit_core::facts::EngineFact::Mysql(culprit_core::facts::MysqlFact::MetadataLockContextScope(
                    result,
                ))),
            ..
        } => &mut result.request.focus,
        SourceObservation::Snapshot {
            header: None,
            scope:
                Some(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::FocusedRequestMemoryScope {
                    result,
                })),
            ..
        } => &mut result.focus,
        SourceObservation::Snapshot {
            header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader { result, .. })),
            scope: None,
            ..
        } => result.focus.as_mut().expect("focused fixture retains its original actor"),
        _ => return,
    };
    let original = CollectionDescription {
        target: focus.target.clone(),
        partition: focus.partition.clone(),
        source: focus.source.clone(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_activity(ActivitySnapshotDescription {
            epoch: Some(focus.epoch.clone()),
            database_writable: focus.database_writable,
            observed_from: focus.original_observed_at.clone(),
            observed_until: focus.original_observed_at.clone(),
            at: focus.original_observed_at.clone(),
            scope: culprit_model::MeasurementScope::Database,
            population: ActivityPopulation::ActiveRequestsOpenTransactionsAndBlockers,
            native_rows: 1,
            observations: 1,
            coverage: StateSourceCoverage::observed(focus.source.clone(), 1, false),
        }),
    };
    let (directory, manifest) = collect_original_mode(
        outbox,
        original,
        vec![TelemetryRecord::from(focus.original.clone())],
        CollectionSelection::plain_activity(),
        SourceShutdown::Quiescent,
        None,
        ("local-evidence", Some(route)),
    )
    .await;
    assert_eq!(manifest.status, CollectionStatus::Complete);
    let file = manifest.files.iter().find(|file| file.stream == TelemetryStream::ActivityObservations).unwrap();
    let rows = std::fs::read_to_string(directory.join(&file.file)).unwrap();
    let row: ExportedRecord = serde_json::from_str(rows.lines().next().unwrap()).unwrap();
    let parent_source = manifest.description.as_ref().unwrap();
    let reference = DiagnosticEvidenceRef::from_export(
        parent_source,
        &digest(&std::fs::read(directory.join("manifest.json")).unwrap()),
        &row,
        0,
    )
    .unwrap();
    let TelemetryRecord::Activity(original) = row.record else { panic!() };
    focus.parent = reference;
    focus.original = *original;
    focus.statement_identity = focus.original.statement_identity.clone().unwrap();
    assert!(focus.matches_parent(parent_source, &focus.original, &focus.parent));
    if let SourceObservation::Activity {
        header: Some(ActivityCaptureHeader::SourceRead(header)),
        scope:
            Some(culprit_core::facts::EngineFact::Mysql(culprit_core::facts::MysqlFact::MetadataLockContextScope(result))),
        ..
    } = &mut source.observation
    {
        header.focus_key =
            SourceReadFocus::for_metadata_lock_request(result.request.focus.clone()).unwrap().key().unwrap();
    }
}

fn outbox_path(directory: &std::path::Path) -> &std::path::Path {
    directory.parent().unwrap().parent().unwrap()
}
#[derive(Clone)]
struct OriginalSource {
    source: CollectionDescription,
    records: Vec<TelemetryRecord>,
    shutdown: SourceShutdown,
    closed: Arc<AtomicBool>,
    acquisition: Option<SourceAcquisitionCase>,
}
#[async_trait::async_trait]
impl SourceFactory<culprit_core::telemetry::BuiltinCaptureFiles> for OriginalSource {
    fn capture_admission(
        &self,
    ) -> std::sync::Arc<dyn crate::collector::capture::CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>>
    {
        crate::collector::capture::test_capture_admission()
    }

    async fn open(&self, request: &CollectionRequest) -> culprit_model::Result<Box<dyn TelemetrySource>> {
        assert!(self.source.matches_request(request).is_ok());
        Ok(Box::new(self.clone()))
    }
}
#[async_trait::async_trait]
impl TelemetrySource for OriginalSource {
    async fn describe(&mut self) -> culprit_model::Result<CollectionDescription> {
        if self.acquisition.is_some_and(|case| case != SourceAcquisitionCase::Complete) {
            return Err(culprit_model::Error::new(
                culprit_model::ErrorCode::PermissionDenied,
                "controlled metadata refusal",
            ));
        }
        // The acquisition-only fixture returns a genuine complete zero-row header, not a fabricated workload.
        let mut source = self.source.clone();
        if self.acquisition.is_some() {
            let SourceObservation::QueryHistory(history) = &mut source.observation else { panic!() };
            history.population_catalog = None;
            history.population_binding = QueryHistoryPopulationBinding::Unknown;
        }
        Ok(source)
    }
    fn query_count(&self) -> u32 {
        if self.acquisition.is_some() { 100 } else { 0 }
    }
    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        self.acquisition.map(|case| {
            let mut metrics = crate::capture_fixtures::source_overhead::native_source_overhead_read_metrics();
            if case == SourceAcquisitionCase::Unconfirmed {
                metrics.active_tasks = 1;
            }
            metrics
        })
    }
    async fn read_page(
        &mut self,
        stream: TelemetryStream,
        cursor: Option<&str>,
    ) -> culprit_model::Result<CollectionRead> {
        assert!(cursor.is_none());
        Ok(CollectionRead::Page {
            records: self.records.iter().filter(|row| row.stream() == stream).cloned().collect(),
            next_cursor: None,
        })
    }
    async fn finish(&mut self) -> culprit_model::Result<SourceCompletion> {
        Ok(match &self.source.observation {
            // History with a retained acquisition owner requires the typed final confirmation, even
            // when this controlled source's original owner and final observed bounds are unchanged.
            SourceObservation::QueryHistory(history) if history.acquisition_owner.is_some() => {
                SourceCompletion::QueryHistory(Box::new(history.clone()))
            }
            _ => SourceCompletion::Verified,
        })
    }
    async fn close(&mut self) -> SourceShutdown {
        self.closed.store(true, Ordering::SeqCst);
        self.shutdown
    }
}

mod diagnostics;
