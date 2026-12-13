//! One bounded public wait view for saved scans and authenticated local originals.
use culprit_core::Report;
use culprit_protocol::reports::wait_counter_report::WaitCounterReport;
use serde_json::{Value, json};
const ENTRY_LIMIT: usize = 5;
pub(super) fn attach(response: &mut Value, report: &Report) {
    match crate::presentation::waits::wait_counters(report) {
        Ok(Some(view)) => response["wait_counters"] = value(view),
        Ok(None) => {}
        Err(reason) => response["wait_counters_unavailable"] = json!(reason),
    }
}
pub fn value(report: &WaitCounterReport) -> Value {
    let bounds = report.context.as_ref().map(|context| {
        let (from, until) = context.bounds();
        json!({"from":from,"until":until})
    });
    json!({"title":report.title,"summary":report.summary,"sources":report.sources,"read_complete":report.read_complete,
        "native_rows":report.native_rows,"observed_rows":report.observed_rows,"presented_rows":report.entries.len().min(ENTRY_LIMIT),
        "entries_limited":report.entries_limited || report.entries.len()>ENTRY_LIMIT,"original_read_bounds":bounds,
        "limitations":report.limitations,"entries":report.entries.iter().take(ENTRY_LIMIT).map(|entry|json!({
            "wait_type":entry.observation.wait_type,"source":entry.observation.source,"scope":entry.observation.scope,
            "reset":entry.observation.reset,"waiting_tasks_count":entry.observation.waiting_tasks_count,
            "wait_time_ms":entry.observation.wait_time_ms,"signal_wait_time_ms":entry.observation.signal_wait_time_ms,
            "max_wait_time_ms":entry.observation.max_wait_time_ms,"resource_wait_time_ms":entry.resource_wait_time_ms,
            "title":entry.title,"explanation":entry.explanation,"metrics":entry.metrics,"issues":entry.issues
        })).collect::<Vec<_>>()})
}

#[cfg(test)]
mod tests;

pub fn captured(analysis: &crate::LocalWaitCounters) -> culprit_model::error::Result<Value> {
    let mut report = value(analysis.report());
    for entry in report["entries"].as_array_mut().into_iter().flatten() {
        let source =
            entry["source"].as_str().ok_or_else(|| culprit_model::error_detail::DeliveryProblem::Integrity.error())?;
        let wait_type = entry["wait_type"]
            .as_str()
            .ok_or_else(|| culprit_model::error_detail::DeliveryProblem::Integrity.error())?;
        let reference = analysis.reference(source, wait_type)?.key()?;
        entry["reference"] = json!(reference);
    }
    let original = analysis.report();
    let bounds = original.context.as_ref().map(|context| {
        let (from, until) = context.bounds();
        json!({"from":from,"until":until})
    });
    Ok(
        json!({"native_rows":original.native_rows,"observed_rows":original.observed_rows,"read_complete":original.read_complete,"native_sources":original.sources,"original_read_bounds":bounds,"analysis":"wait_counters","historical_context":true,"wait_counters":report,
        "collected_from":analysis.collected_from(),"collected_until":analysis.collected_until(),"local_verification_bytes":analysis.bytes_read()}),
    )
}
