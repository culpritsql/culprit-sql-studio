//! A compact projection of the canonical shared view, never a second cache reader or native-owner join.
use crate::presentation::waits::{self, CompletedSpillsUnavailable};
use culprit_core::{CompletedSpillEntry, CompletedSpillReference, Report, Result, SourceOutcome, telemetry::*};
use serde_json::{Value, json};

const ENTRY_LIMIT: usize = 5;

pub(super) fn attach(response: &mut Value, report: &Report) {
    let view = match waits::completed_spills(report) {
        Ok(Some(view)) => view,
        Ok(None) => return,
        Err(gap) => {
            unavailable(response, gap);
            return;
        }
    };
    match value(&view) {
        Ok(value) => response["completed_spills"] = value,
        Err(_) => {
            if let Some(gap) = waits::completed_spills_unavailable(report) {
                unavailable(response, gap);
            }
        }
    }
}

pub fn value(view: &culprit_core::CompletedSpillReport) -> Result<Value> {
    let entries = view.entries.iter().take(ENTRY_LIMIT).map(point).collect::<Result<Vec<_>>>()?;
    Ok(json!({
        "title": view.title, "summary": view.summary,
        "sources": sources(&view.sources), "read_complete": view.read_complete,
        "read_bounds": { "observed_from": view.context.observed_from, "observed_until": view.context.observed_until },
        "native_rows": view.native_rows, "observed_rows": view.observed_rows,
        "definition_read_complete": view.definition_read_complete,
        "definition_read_bounds": view.definition_context.as_ref().map(|context| json!({
            "observed_from": context.observed_from, "observed_until": context.observed_until,
        })),
        "definition_sources": sources(&view.definition_sources),
        "entries_retained": view.entries.len(), "entries_presented": entries.len(),
        "entries_limited": view.entries.len() > ENTRY_LIMIT,
        "entries": entries, "limitations": view.limitations,
    }))
}

fn unavailable(response: &mut Value, gap: CompletedSpillsUnavailable) {
    response["completed_spills_unavailable"] = json!({
        "reason": gap.reason, "sources": sources(&gap.sources),
    });
}

fn point(entry: &CompletedSpillEntry) -> Result<Value> {
    let mut value = entry_details(entry);
    value["reference"] = reference(&entry.observation)?;
    value["definition_reference"] = json!(entry.definition.as_ref().map(reference).transpose()?);
    value["statement_preview_truncated"] = json!(entry.statement_preview_truncated);
    Ok(value)
}

pub(crate) fn entry_details(entry: &CompletedSpillEntry) -> Value {
    json!({
        "state": entry.state, "origin": entry.origin, "monitoring_template_id": entry.monitoring_template_id,
        "statement_binding": entry.statement_binding, "statement_unavailable": entry.statement_unavailable,
        "title": entry.title, "explanation": entry.explanation, "metrics": entry.metrics,
        "investigation": entry.investigation, "verify": entry.verify,
    })
}

fn reference(reference: &CompletedSpillReference) -> Result<Value> {
    if !reference.is_valid() {
        return Err(DeliveryProblem::Integrity.error());
    }
    Ok(match reference {
        CompletedSpillReference::NativeRead { read_key, observation_key } => json!({
            "kind": "native-read", "read_reference": read_key, "observation_reference": observation_key,
        }),
        CompletedSpillReference::Captured { reference } => json!({ "kind": "captured", "reference": reference.key()? }),
    })
}

fn sources(sources: &[SourceOutcome]) -> Vec<Value> {
    sources.iter().map(|source| json!({
        "reference": digest(format!("completed-spill-source-v1:{}", source.source).as_bytes()), "state": source.state,
    })).collect()
}

#[cfg(test)]
mod tests;
