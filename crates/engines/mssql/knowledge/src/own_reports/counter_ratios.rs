//! Ratios of two performance counters, such as the share of pages that were found in memory.
use super::explained;
use crate::{facts::scan::OwnScan, read_sources::resources::PERFORMANCE_COUNTERS, resources::performance::ratios};
use culprit_check_kit::own_reports::{Refused, ReportContext};
use culprit_model::message;
use culprit_mssql_portable::reports::performance::CounterRatioReport;

pub fn scanned<Scan: OwnScan>(context: &ReportContext<'_>, scan: &Scan) -> Option<Result<CounterRatioReport, Refused>> {
    // Every engine's scan has counters, and only the report's owner reads them here.
    if context.server.engine != crate::ID {
        return None;
    }
    let mut samples = scan.counters().iter().filter(|sample| !sample.ratios.is_empty()).peekable();
    samples.peek()?;
    let source = PERFORMANCE_COUNTERS.id;
    let report = ratios::explain(samples, context.source(source), true);
    explained(source, message!("view.counter_ratios.invalid"), report)
}
