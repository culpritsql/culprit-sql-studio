//! A cleanup episode starts at the selected point. A report's other mechanisms
//! supply context only when the same original proves their native source and key.
use super::{ExportProjection, OriginalProjection, invalid, references::reference_at};
use culprit_model::{Result, cleanup_report::CleanupReport, locate_error, message};
use culprit_protocol::{
    NativeRecordIdentity, RetainedRecord, derived_diagnosis::explanation::IncidentExplanation,
    reports::incident_history_report::IncidentHistoryEvidence,
};
use std::collections::HashMap;

pub fn incident<Row: RetainedRecord, Q>(
    original: &dyn OriginalProjection<ExportProjection<Row>>,
    position: usize,
    report: CleanupReport,
) -> Result<IncidentExplanation<Q>> {
    let point = original.records().get(position).ok_or_else(|| locate_error!(invalid()))?;
    let NativeRecordIdentity::Operational { source, key } = point.row().record.native_identity() else {
        return Err(locate_error!(invalid()));
    };
    let Some(entry) =
        report.entries.iter().find(|entry| entry.reference.source == source && entry.reference.observation_key == key)
    else {
        return Ok(IncidentExplanation::default());
    };

    let mut positions = HashMap::new();
    for (index, record) in original.records().iter().enumerate() {
        let NativeRecordIdentity::Operational { source, key } = record.row().record.native_identity() else {
            return Err(locate_error!(invalid()));
        };
        if positions.insert((source, key), index).is_some() {
            return Err(locate_error!(invalid()));
        }
    }

    let mut answer = IncidentExplanation::words(&entry.explanation, &entry.investigation, &entry.verify);
    for sibling in report.entries.iter().filter(|sibling| sibling.reference != entry.reference) {
        let key = (sibling.reference.source.clone(), sibling.reference.observation_key.clone());
        let index =
            positions.remove(&key).filter(|&index| index != position).ok_or_else(|| locate_error!(invalid()))?;
        let reference = reference_at(original, index)?;
        answer.merge_followup(IncidentExplanation::words(
            &sibling.explanation,
            &sibling.investigation,
            &sibling.verify,
        ));
        answer.context_evidence.push(IncidentHistoryEvidence {
            label: sibling.title.clone(),
            capture: reference.capture_ref(),
            reference: Some(reference),
            availability: message!("view.incident_history.evidence.referenced").into(),
        });
    }
    answer.add_limits(report.limitations);
    Ok(answer)
}
