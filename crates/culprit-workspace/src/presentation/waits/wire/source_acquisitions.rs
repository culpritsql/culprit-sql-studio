//! The allowlist is the same sanitized metadata view for direct inspection and historical saved results.
use culprit_core::HistoricalSourceOverhead;
use culprit_model::disclosure::SqlDisclosure;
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
pub fn value_with(
    report: &HistoricalSourceOverhead,
    policy: SqlDisclosure,
    masker: &crate::presentation::mask::IdentityMasker<'_>,
) -> Value {
    if policy.allows_original() {
        return value(report);
    }
    match report {
        HistoricalSourceOverhead::Available { report, .. } => {
            let mut projected = report.as_ref().clone();
            projected.evidence.capture.observation_id =
                masker.mask(culprit_model::SensitiveKind::ObservationId, &projected.evidence.capture.observation_id);
            if let Some(revision) = &mut projected.evidence.capture.revision {
                revision.outbox_id = masker.mask(culprit_model::SensitiveKind::NativeIdentity, &revision.outbox_id);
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
pub(super) fn attach(
    response: &mut Value,
    report: &culprit_core::Report,
    policy: SqlDisclosure,
    masker: &crate::presentation::mask::IdentityMasker<'_>,
) {
    let mut original = crate::source_overhead::explain_snapshot(&report.snapshot);
    if original.is_empty() && !report.sections.source_acquisitions().unwrap_or_default().is_empty() {
        original.push(HistoricalSourceOverhead::Unavailable {
            reason: culprit_model::message!("view.source_overhead.invalid_saved").into(),
        });
    }
    if !original.is_empty() {
        response["source_acquisitions"] =
            Value::Array(original.iter().map(|row| value_with(row, policy, masker)).collect());
    }
}

#[cfg(test)]
mod tests;
