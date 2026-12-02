use super::*;
use culprit_core::local_capture_analysis::MssqlCaptureAnalysis as Analysis;
use culprit_core::telemetry::MssqlDataset;
pub(super) fn attachment(kind: Analysis, dataset: Option<SnapshotDataset>) -> Result<Attachment> {
    if kind == Analysis::ManagedInstanceResources {
        return Ok(Attachment::ResourceSamples(|capture| {
            let bytes = capture.bytes_read();
            let read = capture.into_managed_instance_read()?;
            Ok(CompletedOriginal {
                rows: read.observations.len(),
                bytes,
                evidence: CapturedScanEvidence::managed_instance_resources(Box::new(read))?,
            })
        }));
    }
    let dataset = dataset.ok_or_else(unsupported)?;
    let decode: fn(CompletedSnapshot) -> Result<CapturedScanEvidence> = match kind {
        Analysis::InstanceResources if dataset == SnapshotDataset::Mssql(MssqlDataset::ProcessCpu) => {
            |captured| CapturedScanEvidence::process_cpu(Box::new(captured.into_operational_read()?))
        }
        Analysis::PerformanceCounters
            if dataset == SnapshotDataset::Mssql(MssqlDataset::DatabasePerformanceCounters) =>
        {
            |captured| CapturedScanEvidence::database_performance_counters(Box::new(captured.into_operational_read()?))
        }
        Analysis::CompletedSpills => {
            |captured| Ok(CapturedScanEvidence::CachedRuntime(Box::new(captured.into_cached_runtime_read()?)))
        }
        Analysis::MemoryClerks => {
            |captured| CapturedScanEvidence::memory_clerks(Box::new(captured.into_operational_read()?))
        }
        Analysis::TableMemory => {
            |captured| CapturedScanEvidence::table_memory(Box::new(captured.into_operational_read()?))
        }
        Analysis::IndexConfiguration => {
            |captured| CapturedScanEvidence::index_configuration(Box::new(captured.into_operational_read()?))
        }
        Analysis::IndexedViews => {
            |captured| CapturedScanEvidence::indexed_views(Box::new(captured.into_operational_read()?))
        }
        Analysis::PoolSettings => {
            |captured| CapturedScanEvidence::pool_settings(Box::new(captured.into_pool_settings_read()?))
        }
        Analysis::FullTextPopulations => {
            |captured| CapturedScanEvidence::full_text_populations(Box::new(captured.into_operational_read()?))
        }
        Analysis::HyperscaleLogComponents => {
            |captured| CapturedScanEvidence::hyperscale_log_components(Box::new(captured.into_operational_read()?))
        }
        _ => return Err(unsupported()),
    };
    Ok(Attachment::Snapshot { dataset, decode })
}
