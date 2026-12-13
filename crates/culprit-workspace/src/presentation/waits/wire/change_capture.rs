//! Canonical saved histories remain separate; this bounded projection supplies no current-DB join or new reference.
use crate::presentation::change_capture::ChangeCaptureHistory;
use culprit_model::{SensitiveKind, disclosure::SqlDisclosure};
use serde_json::{Value, json};

use crate::presentation::mask::{IdentityMasker, is_exact_measurement, is_timestamp};

const ENTRIES: usize = 5;
const FIELDS: usize = 8;

pub fn value(history: ChangeCaptureHistory<'_>, policy: SqlDisclosure) -> Value {
    value_with(history, policy, &IdentityMasker::unstamped())
}

pub fn value_with(history: ChangeCaptureHistory<'_>, policy: SqlDisclosure, masker: &IdentityMasker<'_>) -> Value {
    let entries = history
        .entries(ENTRIES, FIELDS)
        .map(|entry| {
            if policy.allows_original() {
                return json!(entry);
            }
            let fields = entry
                .fields
                .iter()
                .map(|field| {
                    let masked_value = field.value.as_deref().map(|raw| {
                        if is_exact_measurement(raw) || is_timestamp(raw) {
                            raw.to_owned()
                        } else {
                            let key = field.key.to_ascii_lowercase();
                            if key.contains("database") || key == "db" {
                                masker.mask(SensitiveKind::DatabaseName, raw)
                            } else if key.contains("file") || key.contains("path") {
                                masker.mask(SensitiveKind::FilePath, raw)
                            } else if key.contains("host") || key.contains("server") || key.contains("endpoint") {
                                masker.mask(SensitiveKind::HostEndpoint, raw)
                            } else if key.contains("session") {
                                masker.mask(SensitiveKind::SessionId, raw)
                            } else if key.contains("table")
                                || key.contains("schema")
                                || key.contains("object")
                                || key.contains("capture")
                                || key.contains("name")
                                || key.contains("job")
                                || key.contains("group")
                            {
                                masker.mask(SensitiveKind::NativeIdentity, raw)
                            } else {
                                policy.opaque(raw).to_owned()
                            }
                        }
                    });
                    json!({"key": field.key, "label": field.label, "value": masked_value})
                })
                .collect::<Vec<_>>();
            json!({
                "title": policy.opaque(entry.title),
                "explanation": policy.opaque(entry.explanation),
                "kind": entry.kind,
                "observed_at": entry.observed_at,
                "fields_available": entry.fields_available,
                "fields": fields,
                "investigation": policy.opaque(entry.investigation),
                "verify": policy.opaque(entry.verify),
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
