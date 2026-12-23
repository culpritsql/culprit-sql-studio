use super::*;
use crate::scan::captured::mssql as reads;
use culprit_core::local_capture_analysis::MssqlCaptureAnalysis as Analysis;
use culprit_core::telemetry::NativeDataset;
use culprit_model::error::Result;
use culprit_mssql_portable::capture::{LabelledSection, MssqlDataset};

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
                evidence: reads::MANAGED_INSTANCE_RESOURCES.admit(owner, Box::new(read))?,
            })
        }));
    }
    let dataset = dataset.ok_or_else(unsupported)?;
    let decode: fn(CompletedSnapshot, culprit_model::Engine) -> Result<CapturedScanEvidence> = match kind {
        Analysis::InstanceResources
            if dataset == SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::ProcessCpu)) =>
        {
            |capture, owner| reads::PROCESS_CPU.completed(capture, owner)
        }
        Analysis::PerformanceCounters
            if dataset == SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::DatabasePerformanceCounters)) =>
        {
            |capture, owner| reads::DATABASE_PERFORMANCE_COUNTERS.completed(capture, owner)
        }
        Analysis::CompletedSpills => {
            |capture, owner| reads::CACHED_RUNTIME.admit(owner, Box::new(capture.into_cached_runtime_read()?))
        }
        Analysis::Section(LabelledSection::PoolSettings) => {
            |capture, owner| reads::POOL_SETTINGS.admit(owner, Box::new(capture.into_pool_settings_read()?))
        }
        Analysis::Section(LabelledSection::MemoryClerks) => {
            |capture, owner| reads::MEMORY_CLERKS.completed(capture, owner)
        }
        Analysis::TableMemory => |capture, owner| reads::TABLE_MEMORY.completed(capture, owner),
        Analysis::IndexConfiguration => |capture, owner| reads::INDEX_CONFIGURATION.completed(capture, owner),
        Analysis::IndexedViews => |capture, owner| reads::INDEXED_VIEWS.completed(capture, owner),
        Analysis::FullTextPopulations => |capture, owner| reads::FULL_TEXT_POPULATIONS.completed(capture, owner),
        Analysis::Section(LabelledSection::HyperscaleLogComponents) => {
            |capture, owner| reads::HYPERSCALE_LOG_COMPONENTS.completed(capture, owner)
        }
        Analysis::Section(LabelledSection::TempdbMetadataMemory) => {
            |capture, owner| reads::TEMPDB_METADATA_MEMORY.completed(capture, owner)
        }
        _ => return Err(unsupported()),
    };
    Ok(Attachment::Snapshot { dataset, decode })
}
