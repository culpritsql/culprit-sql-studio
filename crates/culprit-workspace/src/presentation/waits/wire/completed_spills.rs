//! A compact projection of the canonical shared view, never a second cache reader or native-owner join.

use crate::presentation::mask::IdentityMasker;
use crate::presentation::waits::{self, CompletedSpillsUnavailable};
use culprit_core::{CompletedSpillEntry, CompletedSpillReference, Report, telemetry::*};
use culprit_model::{SensitiveKind, disclosure::SqlDisclosure};
use culprit_model::{coverage::SourceOutcome, error::Result};
use culprit_model::{error_detail::DeliveryProblem, plan::digest};
use serde_json::{Value, json};

const ENTRY_LIMIT: usize = 5;

pub(super) fn attach(response: &mut Value, report: &Report, policy: SqlDisclosure, masker: &IdentityMasker<'_>) {
    let view = match waits::completed_spills(report) {
        Ok(Some(view)) => view,
        Ok(None) => return,
        Err(gap) => {
            unavailable(response, gap);
            return;
        }
    };
    match value_with(&view, policy, masker) {
        Ok(value) => response["completed_spills"] = value,
        Err(_) => {
            if let Some(gap) = waits::completed_spills_unavailable(report) {
                unavailable(response, gap);
            }
        }
    }
}

pub fn value(view: &culprit_core::CompletedSpillReport, policy: SqlDisclosure) -> Result<Value> {
    value_with(view, policy, &IdentityMasker::unstamped())
}

pub fn value_with(
    view: &culprit_core::CompletedSpillReport,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) -> Result<Value> {
    let entries =
        view.entries.iter().take(ENTRY_LIMIT).map(|entry| point(entry, policy, masker)).collect::<Result<Vec<_>>>()?;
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

fn point(entry: &CompletedSpillEntry, policy: SqlDisclosure, masker: &IdentityMasker<'_>) -> Result<Value> {
    let mut value = entry_details(entry);
    value["reference"] = reference(&entry.observation, policy, masker)?;
    value["definition_reference"] =
        json!(entry.definition.as_ref().map(|item| reference(item, policy, masker)).transpose()?);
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

fn is_hex_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn reference(reference: &CompletedSpillReference, policy: SqlDisclosure, masker: &IdentityMasker<'_>) -> Result<Value> {
    if !reference.is_valid() {
        return Err(DeliveryProblem::Integrity.error());
    }
    Ok(match reference {
        CompletedSpillReference::NativeRead { read_key, observation_key } => {
            let obs_ref = if policy.allows_original() || is_hex_digest(observation_key) {
                observation_key.clone()
            } else {
                masker.mask(SensitiveKind::ObservationId, observation_key)
            };
            json!({
                "kind": "native-read", "read_reference": read_key, "observation_reference": obs_ref,
            })
        }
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
