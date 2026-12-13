use super::*;
use culprit_core::local_capture_analysis::MssqlCaptureAnalysis as Analysis;
use culprit_model::error::Result;
use culprit_mssql_portable::capture::MssqlDataset;
pub(super) fn attachment(kind: Analysis, dataset: Option<SnapshotDataset>) -> Result<Attachment> {
    if kind == Analysis::ManagedInstanceResources {
        return Ok(Attachment::ResourceSamples(|capture, owner| {
            let bytes = capture.bytes_read();
            let read = capture.into_managed_instance_read()?;
            culprit_model::engine_access::EngineAccess::admitted(owner)
                .require_owner(read.description.target.engine())?;
            Ok(CompletedOriginal {
                rows: read.observations.len(),
                bytes,
                evidence: CapturedScanEvidence::managed_instance_resources(Box::new(read))?,
            })
        }));
    }
    let dataset = dataset.ok_or_else(unsupported)?;
    let decode: fn(CompletedSnapshot, culprit_model::ResolvedEngine) -> Result<CapturedScanEvidence> = match kind {
        Analysis::InstanceResources if dataset == SnapshotDataset::Mssql(MssqlDataset::ProcessCpu) => {
            |captured, _| CapturedScanEvidence::process_cpu(Box::new(captured.into_operational_read()?))
        }
        Analysis::PerformanceCounters
            if dataset == SnapshotDataset::Mssql(MssqlDataset::DatabasePerformanceCounters) =>
        {
            |captured, owner| {
                CapturedScanEvidence::database_performance_counters(Box::new(captured.into_operational_read()?), owner)
            }
        }
        Analysis::CompletedSpills => {
            |captured, _| Ok(CapturedScanEvidence::CachedRuntime(Box::new(captured.into_cached_runtime_read()?)))
        }
        Analysis::MemoryClerks => {
            |captured, _| CapturedScanEvidence::memory_clerks(Box::new(captured.into_operational_read()?))
        }
        Analysis::TableMemory => {
            |captured, _| CapturedScanEvidence::table_memory(Box::new(captured.into_operational_read()?))
        }
        Analysis::IndexConfiguration => {
            |captured, _| CapturedScanEvidence::index_configuration(Box::new(captured.into_operational_read()?))
        }
        Analysis::IndexedViews => {
            |captured, _| CapturedScanEvidence::indexed_views(Box::new(captured.into_operational_read()?))
        }
        Analysis::PoolSettings => {
            |captured, _| CapturedScanEvidence::pool_settings(Box::new(captured.into_pool_settings_read()?))
        }
        Analysis::FullTextPopulations => {
            |captured, _| CapturedScanEvidence::full_text_populations(Box::new(captured.into_operational_read()?))
        }
        Analysis::HyperscaleLogComponents => {
            |captured, _| CapturedScanEvidence::hyperscale_log_components(Box::new(captured.into_operational_read()?))
        }
        Analysis::TempdbMetadataMemory => {
            |captured, _| CapturedScanEvidence::tempdb_metadata_memory(Box::new(captured.into_operational_read()?))
        }
        _ => return Err(unsupported()),
    };
    Ok(Attachment::Snapshot { dataset, decode })
}
