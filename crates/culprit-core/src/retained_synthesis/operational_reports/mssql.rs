use super::{
    CONFIGURED_LOG_RATES_SOURCE, CachedRuntimeRead, CachedRuntimeReadOrigin, CapturedOperationalRead,
    CompilationEvidence, DATABASE_PROPERTIES_SOURCE, DeliveryProblem, EngineAccess, LocalSnapshotReport,
    NativeReadContext, ObservationBody, ObservationBounds, OwnerVisitor, Result, configured_log_rate_read,
    database_properties_read, invalid, request_memory_acquisition_context, required_source,
    retained_suspect_pages_from_captured, rows_for, single_source,
};
use crate::local_capture_analysis::MssqlSnapshotReport;
use culprit_model::locate_error;

pub(super) fn task_space(read: &CapturedOperationalRead, access: EngineAccess) -> Result<LocalSnapshotReport> {
    let (coverage, rows) = single_source(read)?;
    let context = read.context()?;
    let database = context.target.database().ok_or_else(|| locate_error!(invalid()))?;
    let bounds = ObservationBounds::new(&context.observed_from, &context.observed_until)
        .ok_or_else(|| locate_error!(invalid()))?;
    let observations = rows
        .iter()
        .map(|row| {
            let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::TaskSpace(
                point,
            ))) = &row.body
            else {
                return Err(locate_error!(invalid()));
            };
            if !bounds.contains(&point.observed_at)
                || [&point.before_check, &point.after_check]
                    .into_iter()
                    .flatten()
                    .any(|check| !bounds.contains(&check.observed_at))
                || !point.fits_database_capture(&database.database)
            {
                return Err(locate_error!(invalid()));
            }
            Ok(point.as_ref())
        })
        .collect::<Result<Vec<_>>>()?;
    let source =
        crate::retained_synthesis::collected_resources::read_outcome(coverage, observations.len(), read.read_complete)?;
    Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::TaskSpace(Box::new(
        culprit_core::analysis::task_space::explain(&observations, Some(&source), access)?,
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
    let observations = rows
        .iter()
        .map(|row| {
            let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::ExecutionGrant(point),
            )) = &row.body
            else {
                return Err(locate_error!(invalid()));
            };
            Ok(point.as_ref())
        })
        .collect::<Result<Vec<_>>>()?;
    let source =
        crate::retained_synthesis::collected_resources::read_outcome(coverage, observations.len(), read.read_complete)?;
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
        culprit_core::analysis::configured_log_rates::explain(&native, read.read_complete)?,
    ))))
}

use crate::local_capture_analysis::MssqlCaptureAnalysis;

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
                Box::new(crate::retained_synthesis::collected_resources::table_temporal_from_read(read)?),
            ))),
            MssqlCaptureAnalysis::TableFullText => Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::TableFullText(
                Box::new(crate::retained_synthesis::collected_resources::table_full_text_from_read(read)?),
            ))),
            MssqlCaptureAnalysis::SuspectPages => Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::SuspectPages(
                Box::new(crate::reports::suspect_pages::from_retained(
                    &crate::telemetry::retained_suspect_pages_from_captured(read)?,
                )?),
            ))),
            MssqlCaptureAnalysis::DatabaseProperties => {
                required_source(read, DATABASE_PROPERTIES_SOURCE)?;
                let native = database_properties_read(source, read.observations.clone(), read.read_complete)?;
                Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::DatabaseProperties(Box::new(
                    culprit_core::analysis::database_properties::explain_in(&native, access)?,
                ))))
            }
            MssqlCaptureAnalysis::Compilation => {
                let (coverage, rows) = single_source(read)?;
                let outcome = crate::retained_synthesis::collected_resources::read_outcome(
                    coverage,
                    rows.len(),
                    read.read_complete,
                )?;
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
                Box::new(culprit_core::analysis::table_memory::explain_captured(read)?),
            ))),
            MssqlCaptureAnalysis::ColumnstoreRowgroups => {
                Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::ColumnstoreRowgroups(Box::new(
                    culprit_core::analysis::columnstore_rowgroups::explain_captured(read)?,
                ))))
            }
            MssqlCaptureAnalysis::FullTextPopulations => {
                Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::FullTextPopulations(Box::new(
                    culprit_core::analysis::full_text_populations::explain_captured(read)?,
                ))))
            }
            MssqlCaptureAnalysis::BackupHistory => Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::BackupHistory(
                Box::new(culprit_core::analysis::backup_history::explain_captured(read)?),
            ))),
            MssqlCaptureAnalysis::ChangeFeed => Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::ChangeFeed(
                Box::new(culprit_core::analysis::change_feed::explain_captured(read)?),
            ))),
            MssqlCaptureAnalysis::Cdc => Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::Cdc(Box::new(
                culprit_core::analysis::cdc::explain_captured(read)?,
            )))),
            MssqlCaptureAnalysis::RequestMemory => request_memory(read, access),
            MssqlCaptureAnalysis::TaskSpace => task_space(read, access),
            MssqlCaptureAnalysis::CompletedSpills => {
                let native = CachedRuntimeRead {
                    origin: CachedRuntimeReadOrigin::Captured {
                        capture: read.origin.capture.clone(),
                        source_sha256: read.origin.source_sha256.clone(),
                        positions: read.origin.positions.clone(),
                    },
                    description: source.clone(),
                    observations: read.observations.clone(),
                    read_complete: read.read_complete,
                };
                Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::CompletedSpills(Box::new(
                    culprit_core::analysis::completed_spills::explain_read(&native)?,
                ))))
            }
            MssqlCaptureAnalysis::WaitCounters
            | MssqlCaptureAnalysis::ManagedInstanceResources
            | MssqlCaptureAnalysis::PoolSettings
            | MssqlCaptureAnalysis::PageServerReads
            | MssqlCaptureAnalysis::MemoryClerks
            | MssqlCaptureAnalysis::HyperscaleLogComponents => Err(DeliveryProblem::UnsupportedSchema.error()),
        }
    }
}
