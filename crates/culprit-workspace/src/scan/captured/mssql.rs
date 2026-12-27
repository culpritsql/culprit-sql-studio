//! SQL Server decides which original each analysis accepts and how it can be retained.
//! Most historical evidence keeps its own native scope even if the current database changed.
use super::{AttachmentOption, RegisteredRead, ScanAttachment, Snapshot};
use crate::{LocalCaptureAnalysisKind as Kind, LocalCapturedAnalysis, MssqlCapturedAnalysis as Mssql};
use culprit_core::{
    EngineReportKind,
    facts::mssql::{attach_options as option, own_reports::MssqlReportKind, resources::pool, scan},
    local_capture_analysis::MssqlCaptureAnalysis as Analysis,
    telemetry::{CachedRuntimeRead, CapturedPoolSettingsRead, RecordedPoolSettingsRead},
};
use culprit_model::{error::Result, error_detail::DeliveryProblem};
use culprit_portable_roster::engine_ids;

fn require_valid(valid: bool) -> Result<()> {
    valid.then_some(()).ok_or_else(|| DeliveryProblem::InvalidContract.error())
}

fn require_empty<T>(slot: Option<T>) -> Result<()> {
    slot.is_none().then_some(()).ok_or_else(|| DeliveryProblem::Conflict.error())
}

/// Saved singletons accepting an exact repeat can never replace a different or withheld original.
fn retain_unchanged<T: PartialEq>(
    snapshot: &mut Snapshot,
    original: T,
    current: fn(&Snapshot) -> Option<&T>,
    store: fn(&mut Snapshot, Option<Box<T>>) -> Result<()>,
) -> Result<()> {
    match current(snapshot) {
        Some(saved) if saved == &original => Ok(()),
        Some(_) => Err(DeliveryProblem::Conflict.error()),
        None => store(snapshot, Some(Box::new(original))),
    }
}

pub(in crate::scan) const CACHED_RUNTIME: RegisteredRead<CachedRuntimeRead> = RegisteredRead {
    engine: engine_ids::MSSQL,
    validate: |read, _| require_valid(read.is_captured() && read.is_valid()),
    append: |snapshot, read| {
        require_empty(scan::cached_runtime(snapshot))?;
        require_valid(snapshot.matches_captured_database(&read.description.target))?;
        scan::set_cached_runtime(snapshot, Some(read))
    },
};

pub(crate) const POOL_SETTINGS: RegisteredRead<CapturedPoolSettingsRead> = RegisteredRead {
    engine: engine_ids::MSSQL,
    validate: |read, _| pool::settings::report::explain_capture(read).map(drop),
    append: |snapshot, read| {
        retain_unchanged(
            snapshot,
            RecordedPoolSettingsRead::Captured { read },
            scan::pool_settings,
            scan::set_pool_settings,
        )
    },
};

pub(super) fn options() -> impl Iterator<Item = AttachmentOption> {
    [
        (option::NUMA_NODES, ScanAttachment::NUMA_NODES),
        (option::CHANGE_DATA_CAPTURE, ScanAttachment::CHANGE_DATA_CAPTURE),
        (option::CHANGE_FEED, ScanAttachment::CHANGE_FEED),
        (option::MANAGED_INSTANCE_RESOURCES, ScanAttachment::MANAGED_INSTANCE_RESOURCES),
        (option::HYPERSCALE_LOG_COMPONENTS, ScanAttachment::HYPERSCALE_LOG_COMPONENTS),
        (option::MEMORY_CLERKS, ScanAttachment::MEMORY_CLERKS),
        (option::TEMPDB_METADATA_MEMORY, ScanAttachment::TEMPDB_METADATA_MEMORY),
        (option::POOL_SETTINGS, ScanAttachment::POOL_SETTINGS),
    ]
    .into_iter()
    .map(|(own, attachment)| attachment.option(own.name, own.help))
}

impl ScanAttachment {
    pub const DATABASE_PERFORMANCE_COUNTERS: Self =
        Self::own(EngineReportKind::Mssql(MssqlReportKind::PerformanceCounters));
    pub const TABLE_MEMORY: Self = Self::own(EngineReportKind::Mssql(MssqlReportKind::TableMemory));
    pub const FULL_TEXT_POPULATIONS: Self = Self::own(EngineReportKind::Mssql(MssqlReportKind::FullTextPopulations));
    pub const NUMA_NODES: Self = Self::own(EngineReportKind::Mssql(MssqlReportKind::NumaNodes));
    pub const CHANGE_DATA_CAPTURE: Self = Self::own(EngineReportKind::Mssql(MssqlReportKind::Cdc));
    pub const CHANGE_FEED: Self = Self::own(EngineReportKind::Mssql(MssqlReportKind::ChangeFeed));
    pub const MANAGED_INSTANCE_RESOURCES: Self =
        Self::own(EngineReportKind::Mssql(MssqlReportKind::ManagedInstanceResources));
    pub const HYPERSCALE_LOG_COMPONENTS: Self =
        Self::own(EngineReportKind::Mssql(MssqlReportKind::HyperscaleLogComponents));
    pub const MEMORY_CLERKS: Self = Self::own(EngineReportKind::Mssql(MssqlReportKind::MemoryClerks));
    pub const TEMPDB_METADATA_MEMORY: Self = Self::own(EngineReportKind::Mssql(MssqlReportKind::TempdbMetadataMemory));
    /// Unlike an own report, a scan takes the same settings twice.
    pub const POOL_SETTINGS: Self = Self::new(Kind::Mssql(Analysis::PoolSettings), |captured, owner| match captured {
        LocalCapturedAnalysis::Mssql(Mssql::PoolSettings(pool)) => POOL_SETTINGS.admit(owner, pool.into_read()),
        _ => Err(DeliveryProblem::InvalidContract.error()),
    });
}
