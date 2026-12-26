//! The server's own performance counters, and beside them a saved read of the counters of one database.
use crate::{
    facts::scan::{self, OwnScan, SavedIn},
    read_sources::resources::PERFORMANCE_COUNTERS,
    resources::performance::report::{PerformanceCounterReport, explain_database_captured, snapshot, unavailable},
};
use culprit_check_kit::own_reports::{Refused, ReportContext};
use culprit_model::{engine_access::EngineAccess, message};
use culprit_mssql_portable::reports::performance::PerformanceCounterPopulation;
use culprit_protocol::capture_history::RecordedRead;

/// Take a saved read that doesn't hold up out of the scan, for whoever reads the scan later. The section proves the read
/// itself and says the same before and after. The outcome of the scan's own counters stays as it is.
pub fn withdraw_unproven<Scan: OwnScan>(scan: &mut Scan, access: EngineAccess) {
    if let Some(recorded) = scan::database_performance_counters_mut(scan)
        && explain_recorded::<Scan>(recorded, access).is_err()
    {
        *recorded = RecordedRead::Unavailable { reason: message!("view.performance_counters.invalid") };
    }
}

pub fn scanned<Scan: OwnScan>(
    context: &ReportContext<'_>,
    scan: &Scan,
) -> Vec<Result<PerformanceCounterReport, Refused>> {
    let invalid = || message!("view.performance_counters.invalid");
    let mut reports = Vec::new();
    let current = context
        .access
        .require_owner(context.server.engine.clone())
        .and_then(|_| snapshot(context.access.resolved().spec(), scan.counters(), context.sources));
    match current {
        Ok(report) => reports.extend(report.map(Ok)),
        // The scan names the failure, and the section stays in its place and says it too.
        Err(_) => {
            reports.push(Err(Refused { source: PERFORMANCE_COUNTERS.id.to_owned(), reason: invalid() }));
            reports.push(Ok(unavailable(PerformanceCounterPopulation::SharedServer, &invalid())));
        }
    }
    if let Some(recorded) = scan::database_performance_counters(scan) {
        let report = explain_recorded::<Scan>(recorded, context.access);
        reports.push(Ok(
            report.unwrap_or_else(|_| unavailable(PerformanceCounterPopulation::SelectedDatabase, &invalid()))
        ));
    }
    reports
}

fn explain_recorded<Scan: OwnScan>(
    recorded: &SavedIn<Scan>,
    access: EngineAccess,
) -> culprit_model::Result<PerformanceCounterReport> {
    match recorded {
        RecordedRead::Captured { read } => explain_database_captured(read, access),
        RecordedRead::Unavailable { reason } => Ok(unavailable(PerformanceCounterPopulation::SelectedDatabase, reason)),
    }
}
