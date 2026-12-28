//! Select retained wait drill-downs for the shared presentation boundary.

use culprit_core::{Report, StatementWorkReport, source_id, telemetry::StatementCounterSnapshot};
use culprit_model::t;
use culprit_protocol::reports::{
    connection_outcome_report::ConnectionOutcomeReport, wait_counter_report::WaitCounterReport,
};

struct StatementWork<'a> {
    view: &'a StatementWorkReport,
    original: &'a StatementCounterSnapshot,
}

/// A cached explanation may only accompany the same original, even when both owners are admitted.
fn statement_work(report: &Report) -> Result<Option<StatementWork<'_>>, String> {
    let Some(original) = report.snapshot.statement_work() else {
        return Ok(None);
    };
    let view = report
        .sections
        .statement_work()
        .filter(|view| view.source == original.source && view.context == original.context)
        .ok_or_else(|| t!("view.statement_work.invalid"))?;
    Ok(Some(StatementWork { view, original }))
}

fn connection_outcomes(report: &Report) -> Result<Option<ConnectionOutcomeReport>, String> {
    match culprit_core::analysis::connection_outcomes::explain_snapshot(&report.snapshot) {
        Ok(Some(view)) => Ok(Some(view)),
        Ok(None) => match report.snapshot.source_problem(&[source_id::SESSIONS]) {
            Some(reason) => Err(reason),
            None => Ok(None),
        },
        Err(_) => Err(t!("view.connection_outcomes.invalid")),
    }
}

fn wait_counters(report: &Report) -> Result<Option<&WaitCounterReport>, String> {
    if let Some(view) = report.sections.wait_counters() {
        Ok(Some(view))
    } else if report.snapshot.pressure.as_ref().is_some_and(|pressure| pressure.native.wait_counters.is_some())
        || report.snapshot.source_problem(&[source_id::WAITS]).is_some()
    {
        Err(t!("view.wait_counters.invalid"))
    } else {
        Ok(None)
    }
}

pub mod overview;

pub mod wire;
