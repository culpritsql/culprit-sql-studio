//! The allowlist is the same sanitized metadata view for direct inspection and historical saved results.
use culprit_core::HistoricalSourceOverhead;
use culprit_model::disclosure::SqlDisclosure;
use culprit_model::{hide_secrets, without_secrets};
use serde_json::{Value, json};
pub fn value(report: &HistoricalSourceOverhead) -> Value {
    match report {
        HistoricalSourceOverhead::Available { report, .. } => json!({
            "kind":"available", "report":report, "historical_context":true,
        }),
        HistoricalSourceOverhead::Unavailable { reason } => json!({
            "kind":"unavailable", "reason":reason, "historical_context":true,
        }),
    }
}
pub fn value_with(report: &HistoricalSourceOverhead, policy: SqlDisclosure) -> Value {
    if policy.allows_original() {
        return value(report);
    }
    match report {
        HistoricalSourceOverhead::Available { report, .. } => {
            let mut projected = report.as_ref().clone();
            projected.evidence.capture.observation_id =
                without_secrets(&projected.evidence.capture.observation_id).into_owned();
            if let Some(revision) = &mut projected.evidence.capture.revision {
                hide_secrets([&mut revision.outbox_id]);
            }
            json!({
                "kind":"available", "report":projected, "historical_context":true,
            })
        }
        HistoricalSourceOverhead::Unavailable { reason } => json!({
            "kind":"unavailable", "reason":policy.report_text(reason), "historical_context":true,
        }),
    }
}
pub(super) fn attach(response: &mut Value, report: &culprit_core::Report, policy: SqlDisclosure) {
    let mut original = crate::source_overhead::explain_snapshot(&report.snapshot);
    if original.is_empty() && !report.sections.source_acquisitions().unwrap_or_default().is_empty() {
        original.push(HistoricalSourceOverhead::Unavailable {
            reason: culprit_model::message!("view.source_overhead.invalid_saved").into(),
        });
    }
    if !original.is_empty() {
        response["source_acquisitions"] = Value::Array(original.iter().map(|row| value_with(row, policy)).collect());
    }
}

#[cfg(test)]
mod tests;
