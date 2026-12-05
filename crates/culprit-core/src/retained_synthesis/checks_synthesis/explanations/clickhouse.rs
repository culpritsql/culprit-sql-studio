//! Bind the owner's explanation to the exact original receipts.
use super::*;
use crate::{evidence::NativeProjection, t};
use culprit_clickhouse_knowledge::health::original as meaning;
use culprit_model::locate_error;

const MAX_CONTEXT_REFERENCES: usize = 6;

fn checked<'a>(source: &CollectionDescription, record: &'a TelemetryRecord) -> Option<&'a ClickHouseObservation> {
    crate::telemetry::checked_observation(source, record.operational()?).ok()
}

pub(super) fn explain_retained_original(
    original: &dyn OriginalProjection<NativeProjection>,
    position: usize,
) -> Result<Explanation> {
    let source = original.source();
    let record = &original.records().get(position).ok_or_else(|| locate_error!(invalid()))?.row().record;
    let Some(DiagnosticOriginalCondition::ClickHouse { .. }) = DiagnosticOriginalCondition::from_record(source, record)
    else {
        return Err(locate_error!(invalid()));
    };
    let point = record.clickhouse_observation().ok_or_else(|| locate_error!(invalid()))?;
    let native = meaning::explain(point).ok_or_else(|| locate_error!(invalid()))?;
    let mut words = Explanation::words(&native.mechanism, &native.action, &native.verify);
    words.victim_summary = Some(native.title);
    for (sibling, row) in original.records().iter().enumerate() {
        if sibling == position {
            continue;
        }
        let Some(context) = checked(source, &row.row().record) else { continue };
        if let Some(label) = meaning::context_label(point, context) {
            let reference = original.reference(sibling)?;
            words.context_evidence.push(IncidentHistoryEvidence {
                label,
                capture: reference.capture_ref(),
                reference: Some(reference),
                availability: t!("view.incident_history.evidence.referenced"),
            });
            if words.context_evidence.len() == MAX_CONTEXT_REFERENCES {
                break;
            }
        }
    }
    Ok(words)
}

pub(super) fn accepts_retained_observation(source: &CollectionDescription, record: &TelemetryRecord) -> bool {
    checked(source, record).is_some()
}
