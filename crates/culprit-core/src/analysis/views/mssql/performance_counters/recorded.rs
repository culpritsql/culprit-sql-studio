//! The original selected population is independent of a later scan's namespace, member and clocks.
use super::{
    CapturedOperationalRead, PerformanceCounterPopulation, PerformanceCounterReport, RecordedPerformanceCounters,
    Result, SnapshotDataset, explain_source_in, into_report, invalid,
};
use crate::telemetry::NativeDataset;
use culprit_model::locate_error;
use culprit_mssql::resources::performance::report::{append_historical_limitation, unavailable_presentation};
use culprit_mssql_portable::capture::MssqlDataset;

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
    let rows = read.observations.iter().collect::<Vec<_>>();
    let mut report = explain_source_in(&read.description, coverage, &rows, read.read_complete, engine)?;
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

pub fn unavailable(
    population: PerformanceCounterPopulation,
    reason: &culprit_model::i18n::Message,
) -> PerformanceCounterReport {
    into_report(unavailable_presentation(population, reason), None)
}
