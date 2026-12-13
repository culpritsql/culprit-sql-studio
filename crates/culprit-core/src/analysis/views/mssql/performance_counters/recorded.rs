//! The original selected population is independent of a later scan's namespace, member and clocks.
use super::{PerformanceCounterReport, Result, SnapshotDataset, explain_read, invalid};
use crate::telemetry::{CapturedOperationalRead, NativeDataset, RecordedPerformanceCounters};
use culprit_model::locate_error;
use culprit_mssql::resources::performance::report::{append_historical_limitation, unavailable};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::reports::performance::PerformanceCounterPopulation;

pub fn explain_database_captured(
    read: &CapturedOperationalRead,
    engine: culprit_model::engine_access::EngineAccess,
) -> Result<PerformanceCounterReport> {
    if !read.is_valid()
        || read.description.observation.snapshot().is_none_or(|header| {
            header.dataset != SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::DatabasePerformanceCounters))
        })
    {
        return Err(locate_error!(invalid()));
    }
    let coverage =
        read.source_coverage(crate::source_id::PERFORMANCE_COUNTERS).ok_or_else(|| locate_error!(invalid()))?;
    let mut report = explain_read(&read.description, coverage, read.observations.iter(), read.read_complete, engine)?;
    append_historical_limitation(&mut report.limitations);
    Ok(report)
}

pub fn explain_recorded(
    recorded: &RecordedPerformanceCounters,
    engine: culprit_model::engine_access::EngineAccess,
) -> Result<PerformanceCounterReport> {
    match recorded {
        RecordedPerformanceCounters::Captured { read } => explain_database_captured(read, engine),
        RecordedPerformanceCounters::Unavailable { reason } => {
            Ok(unavailable(PerformanceCounterPopulation::SelectedDatabase, reason))
        }
    }
}
