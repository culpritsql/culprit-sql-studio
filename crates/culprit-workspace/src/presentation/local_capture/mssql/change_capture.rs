//! Compact public fields use the same bounded entry view as a saved history.
use crate::LocalSnapshotAnalysis;
use culprit_core::reports::change_capture_report::ChangeCaptureHistory;
use serde_json::{Value, json};

const DISPLAY_FIELDS: usize = 8;

pub(super) fn value(analysis: &LocalSnapshotAnalysis, history: ChangeCaptureHistory<'_>) -> Value {
    let entries = history
        .entries(super::ENTRY_LIMIT, DISPLAY_FIELDS)
        .map(|entry| {
            let omitted = entry.fields_available - entry.fields.len();
            let mut value = json!(entry);
            value["reference"] = json!(super::reference(analysis, entry.observation_key));
            value["fields_omitted"] = json!(omitted);
            value
        })
        .collect();
    let mut value = super::summary(
        history.title,
        history.summary,
        Some(history.source_state),
        &None,
        history.limitations,
        history.entries_available(),
        entries,
    );
    value["read_complete"] = json!(history.read_complete);
    value
}
