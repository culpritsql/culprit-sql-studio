//! Canonical saved histories remain separate; this bounded projection supplies no current-DB join or new reference.
use crate::presentation::change_capture::ChangeCaptureHistory;
use culprit_model::disclosure::SqlDisclosure;
use serde_json::{Value, json};

const ENTRIES: usize = 5;
const FIELDS: usize = 8;

pub fn value(history: ChangeCaptureHistory<'_>, policy: SqlDisclosure) -> Value {
    let entries = history
        .entries(ENTRIES, FIELDS)
        .map(|entry| {
            // The fields hold IDs, counts, clocks and the engine's word for a phase.
            let fields = entry
                .fields
                .iter()
                .map(|field| {
                    let value = field.value.as_deref().map(culprit_model::without_secrets);
                    json!({"key": field.key, "label": field.label, "value": value})
                })
                .collect::<Vec<_>>();
            json!({
                "title": policy.report_text(entry.title),
                "explanation": policy.report_text(entry.explanation),
                "kind": entry.kind,
                "observed_at": entry.observed_at,
                "fields_available": entry.fields_available,
                "fields": fields,
                "investigation": policy.report_text(entry.investigation),
                "verify": policy.report_text(entry.verify),
            })
        })
        .collect::<Vec<_>>();
    json!({"title":history.title,"summary":history.summary,"source_state":history.source_state,"sources":history.sources,
        "read_complete":history.read_complete,"limitations":history.limitations,
        "entries_available":history.entries_available(),"entries_presented":entries.len(),
        "entries_omitted":history.entries_available()-entries.len(),"entries":entries,
        "historical_context":true,"original_read_bounds":history.original_read_bounds})
}
#[cfg(test)]
mod tests;
