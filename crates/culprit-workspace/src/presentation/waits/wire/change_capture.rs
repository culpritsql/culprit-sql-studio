//! Canonical saved histories remain separate; this bounded projection supplies no current-DB join or new reference.
use culprit_core::reports::change_capture_report::ChangeCaptureHistory;
use serde_json::{Value, json};
const ENTRIES: usize = 5;
const FIELDS: usize = 8;
fn value(history: ChangeCaptureHistory<'_>) -> Value {
    let entries = history.entries(ENTRIES, FIELDS).collect::<Vec<_>>();
    json!({"title":history.title,"summary":history.summary,"source_state":history.source_state,"sources":history.sources,
        "read_complete":history.read_complete,"limitations":history.limitations,
        "entries_available":history.entries_available(),"entries_presented":entries.len(),
        "entries_omitted":history.entries_available()-entries.len(),"entries":entries,
        "historical_context":true,"original_read_bounds":history.original_read_bounds})
}
pub(super) fn attach(response: &mut Value, report: &culprit_core::Report) {
    let mut histories = json!({});
    if let Some(reports) = &report.change_capture.cdc {
        histories["cdc"] = json!(reports.iter().map(|report| value(report.into())).collect::<Vec<_>>());
    }
    if let Some(reports) = &report.change_capture.change_feed {
        histories["change_feed"] = json!(reports.iter().map(|report| value(report.into())).collect::<Vec<_>>());
    }
    response["change_capture"] = histories;
}
#[cfg(test)]
mod tests;
