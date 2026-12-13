use super::{
    CachedRuntimeRead, CapturedOperationalRead, CompilationEvidence, DeliveryProblem, EngineAccess,
    LocalSnapshotReport, OwnerVisitor, Result, configured_log_rate_read, database_properties_read, invalid,
    required_source, rows_for, single_source,
};
use crate::local_capture_analysis::MssqlSnapshotReport;
use crate::telemetry::{ExecutionGrantObservation, TaskSpaceObservation};
use culprit_model::locate_error;
use culprit_model::time::ObservationBounds;
use culprit_mssql::{
    catalog::database_properties::DATABASE_PROPERTIES_SOURCE, resources::log_rates::CONFIGURED_LOG_RATES_SOURCE,
};
use culprit_protocol::NativeReadContext;

pub(in crate::retained_synthesis) fn task_allocations<'a>(
    rows: Vec<&'a crate::Observation>,
    database: &str,
    bounds: &ObservationBounds,
) -> Result<Vec<&'a TaskSpaceObservation>> {
    rows.into_iter()
        .map(|row| {
            row.body
                .task_allocation()
                .filter(|point| point.within_bounds(bounds) && point.fits_database_capture(database))
                .ok_or_else(|| locate_error!(invalid()))
        })
        .collect()
}

pub(in crate::retained_synthesis) fn execution_grants(
    rows: Vec<&crate::Observation>,
) -> Result<Vec<&ExecutionGrantObservation>> {
    rows.into_iter().map(|row| row.body.execution_grant().ok_or_else(|| locate_error!(invalid()))).collect()
}

pub(super) fn task_space(read: &CapturedOperationalRead, access: EngineAccess) -> Result<LocalSnapshotReport> {
    let (coverage, rows) = single_source(read)?;
    let context = read.context()?;
    let database = context.target.database().ok_or_else(|| locate_error!(invalid()))?;
    let bounds = ObservationBounds::new(&context.observed_from, &context.observed_until)
        .ok_or_else(|| locate_error!(invalid()))?;
    let observations = task_allocations(rows, &database.database, &bounds)?;
    let source = culprit_model::coverage::read_outcome(coverage, observations.len(), read.read_complete)?;
    Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::TaskSpace(Box::new(
        culprit_mssql::request_work::task_space::report::explain(&observations, Some(&source), access.grammar())?,
    ))))
}

pub(super) fn request_memory(read: &CapturedOperationalRead, access: EngineAccess) -> Result<LocalSnapshotReport> {
    let context = crate::telemetry::request_memory_acquisition_context(&read.description)?;
    let owner = read.description.target.engine();
    if context.target.engine() != owner {
        return Err(locate_error!(invalid()));
    }
    // The dataset declares its owner even when this acquisition returned no grants.
    OwnerVisitor::walk(&read.description.observation.collection(), &mut |engine| *engine == owner)
        .map_err(|_| locate_error!(invalid()))?;
    let (coverage, rows) = single_source(read)?;
    let observations = execution_grants(rows)?;
    let source = culprit_model::coverage::read_outcome(coverage, observations.len(), read.read_complete)?;
    let report = culprit_core::analysis::request_memory::explain_in(
        culprit_core::analysis::request_memory::RequestMemoryEvidence {
            context: &context,
            observations: &observations,
        },
        Some(&source),
        access,
    )?;
    Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::RequestMemory(Box::new(report))))
}

pub(super) fn configured_log_rates(read: &CapturedOperationalRead) -> Result<LocalSnapshotReport> {
    let coverage = required_source(read, CONFIGURED_LOG_RATES_SOURCE)?;
    let point = match rows_for(read, coverage).as_slice() {
        [] => None,
        [row] => match &row.body {
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::ConfiguredLogRateLimits(point),
            )) => Some(point.as_ref().clone()),
            _ => return Err(locate_error!(invalid())),
        },
        _ => return Err(locate_error!(invalid())),
    };
    let native = configured_log_rate_read(&read.description, point)?;
    Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::ConfiguredLogRates(Box::new(
        culprit_mssql::configured_log_rates::explain(&native, read.read_complete)?,
    ))))
}

use crate::local_capture_analysis::MssqlCaptureAnalysis;

fn recorded_tables(
    read: &CapturedOperationalRead,
) -> Result<culprit_mssql::catalog::interpretation::CatalogOriginal<'_>> {
    crate::analysis::table_catalog::original(
        &read.description,
        read.observations.iter(),
        culprit_mssql::catalog::interpretation::CatalogSource::Recorded,
        read.read_complete,
    )
}

impl MssqlCaptureAnalysis {
    pub(super) fn explain_retained_read(
        self,
        read: &CapturedOperationalRead,
        context: NativeReadContext,
        access: EngineAccess,
    ) -> Result<LocalSnapshotReport> {
        let source = &read.description;
        match self {
            MssqlCaptureAnalysis::PerformanceCounters => {
                let coverage = required_source(read, crate::source_id::PERFORMANCE_COUNTERS)?;
                let rows = rows_for(read, coverage);
                Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::PerformanceCounters(Box::new(
                    culprit_core::analysis::performance_counters::explain_source_in(
                        source,
                        coverage,
                        &rows,
                        read.read_complete,
                        access,
                    )?,
                ))))
            }
            MssqlCaptureAnalysis::TempdbMetadataMemory => {
                Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::TempdbMetadataMemory(Box::new(
                    culprit_core::analysis::tempdb_metadata_memory::explain_captured(read)?,
                ))))
            }
            MssqlCaptureAnalysis::InstanceResources => {
                Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::InstanceResources(Box::new(
                    culprit_core::analysis::instance_resources::explain_captured(read)?,
                ))))
            }
            MssqlCaptureAnalysis::IndexedViews => Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::IndexedViews(
                Box::new(culprit_core::analysis::indexed_views::explain_captured(read)?),
            ))),
            MssqlCaptureAnalysis::IndexConfiguration => {
                Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::IndexConfiguration(Box::new(
                    culprit_core::analysis::index_configuration::explain_captured(read)?,
                ))))
            }
            MssqlCaptureAnalysis::TableTemporal => Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::TableTemporal(
                Box::new(recorded_tables(read).and_then(|tables| tables.temporal()).map_err(|cause| {
                    crate::retained_synthesis::remap_integrity(&cause, |error| locate_error!(error))
                })?),
            ))),
            MssqlCaptureAnalysis::TableFullText => Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::TableFullText(
                Box::new(recorded_tables(read).and_then(|tables| tables.full_text()).map_err(|cause| {
                    crate::retained_synthesis::remap_integrity(&cause, |error| locate_error!(error))
                })?),
            ))),
            MssqlCaptureAnalysis::DatabaseProperties => {
                required_source(read, DATABASE_PROPERTIES_SOURCE)?;
                let native = database_properties_read(source, read.observations.clone(), read.read_complete)?;
                Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::DatabaseProperties(Box::new(
                    culprit_mssql::catalog::database_properties::explain(&native, access.resolved())?,
                ))))
            }
            MssqlCaptureAnalysis::Compilation => {
                let (coverage, rows) = single_source(read)?;
                let outcome = culprit_model::coverage::read_outcome(coverage, rows.len(), read.read_complete)?;
                Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::Compilation(Box::new(
                    culprit_core::analysis::compilation::explain(CompilationEvidence {
                        engine: access,
                        context: Some(&context),
                        observations: &rows,
                        source: Some(&outcome),
                        definitions: None,
                    })?,
                ))))
            }
            MssqlCaptureAnalysis::ConfiguredLogRates => configured_log_rates(read),
            MssqlCaptureAnalysis::TableMemory => Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::TableMemory(
                Box::new(culprit_core::telemetry::table_memory_from_capture(read)?),
            ))),
            MssqlCaptureAnalysis::ColumnstoreRowgroups => {
                Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::ColumnstoreRowgroups(Box::new(
                    culprit_core::analysis::columnstore_rowgroups::explain_captured(read)?,
                ))))
            }
            MssqlCaptureAnalysis::FullTextPopulations => {
                Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::FullTextPopulations(Box::new(
                    culprit_core::telemetry::full_text_populations_from_capture(read)?,
                ))))
            }
            MssqlCaptureAnalysis::BackupHistory => Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::BackupHistory(
                Box::new(culprit_core::analysis::backup_history::explain_captured(read)?),
            ))),
            MssqlCaptureAnalysis::ChangeFeed => Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::ChangeFeed(
                Box::new(culprit_core::telemetry::change_feed_from_capture(read)?),
            ))),
            MssqlCaptureAnalysis::Cdc => Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::Cdc(Box::new(
                culprit_core::telemetry::cdc_from_capture(read)?,
            )))),
            MssqlCaptureAnalysis::RequestMemory => request_memory(read, access),
            MssqlCaptureAnalysis::TaskSpace => task_space(read, access),
            MssqlCaptureAnalysis::CompletedSpills => {
                let native = CachedRuntimeRead::from_capture(read.clone());
                Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::CompletedSpills(Box::new(
                    culprit_core::analysis::completed_spills::explain_read(&native)?,
                ))))
            }
            MssqlCaptureAnalysis::SuspectPages
            | MssqlCaptureAnalysis::WaitCounters
            | MssqlCaptureAnalysis::ManagedInstanceResources
            | MssqlCaptureAnalysis::PoolSettings
            | MssqlCaptureAnalysis::PageServerReads
            | MssqlCaptureAnalysis::MemoryClerks
            | MssqlCaptureAnalysis::HyperscaleLogComponents => Err(DeliveryProblem::UnsupportedSchema.error()),
        }
    }
}
