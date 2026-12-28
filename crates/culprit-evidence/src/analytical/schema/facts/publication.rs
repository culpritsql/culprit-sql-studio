//! Analytical facts keep full native details in recovery when their encoded size exceeds the inline budget.

use super::{Deadlock, NativeFact, Operational, cell};
use crate::analytical::payloads::{Shown, text_in_details};
use culprit_model::{MeasurementScope, Result, error_detail::DeliveryProblem, locate_error, plan::digest};
use culprit_protocol::{DeadlockEvent, ObservedSourceId};
use serde_json::{Value, json};

const MAX_INLINE_DETAIL_BYTES: usize = 128 * 1024;

impl NativeFact {
    pub fn from_tagged(tagged: &Value, source: &str, key: &str) -> Result<Self> {
        let (kind, details) = tagged_payload(tagged)?;
        Self::projected(source, kind, key, details)
    }

    pub fn from_own(fact: &Value, source: &str, key: &str) -> Result<Self> {
        let (kind, details) = engine_payload(fact)?;
        Self::projected(source, kind, key, details)
    }

    fn projected(source: &str, kind: String, key: &str, details: Value) -> Result<Self> {
        let detail = detail(details)?;
        Ok(Self {
            native_source: json!(source),
            fact_kind: json!(kind),
            fact_key: json!(key),
            detail_state: detail.state,
            detail_sha256: detail.sha256,
            details: detail.value,
        })
    }
}
impl Operational {
    pub fn from_tagged(
        tagged: &Value,
        source: &ObservedSourceId,
        scope: &MeasurementScope,
        key: &str,
        envelope: Value,
    ) -> Result<Self> {
        let (kind, details) = tagged_payload(tagged)?;
        let detail = detail(details)?;
        Ok(Self {
            native_source: cell(source)?,
            measurement_scope: cell(scope)?,
            fact_kind: json!(kind),
            fact_key: json!(key),
            observation_envelope: envelope,
            detail_state: detail.state,
            detail_sha256: detail.sha256,
            details: detail.value,
        })
    }
}

fn engine_payload(value: &Value) -> Result<(String, Value)> {
    let engine = value
        .get("engine")
        .and_then(Value::as_str)
        .ok_or_else(|| locate_error!(invalid(), "evidence.tagged_payload.engine"))?;
    let inner_kind = value
        .pointer("/fact/kind")
        .and_then(Value::as_str)
        .ok_or_else(|| locate_error!(invalid(), "evidence.tagged_payload.engine_fact_kind"))?;
    let details = value
        .pointer("/fact/data")
        .ok_or_else(|| locate_error!(invalid(), "evidence.tagged_payload.engine_fact_data"))?
        .clone();
    Ok((format!("{engine}:{inner_kind}"), details))
}

fn tagged_payload(tagged: &Value) -> Result<(String, Value)> {
    let kind = tagged
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| locate_error!(invalid(), "evidence.tagged_payload.kind"))?;
    let data = tagged.get("data").ok_or_else(|| locate_error!(invalid(), "evidence.tagged_payload.data"))?;
    if kind == "engine" { engine_payload(data) } else { Ok((kind.to_owned(), data.clone())) }
}

impl Deadlock {
    /// A long statement is normal, and whoever reads the row during an incident needs all of it. So only a graph that has
    /// no room keeps the beginnings, and the row says so.
    pub fn from_event(row: &DeadlockEvent) -> Result<Self> {
        let whole = detail(deadlock_details(row, Shown::Whole)?)?;
        let detail = if whole.is_inline() { whole } else { detail(deadlock_details(row, Shown::Beginning)?)? };
        Ok(Self {
            event_position: json!(row.position),
            file_id: json!(row.file_id),
            file_offset: json!(row.file_offset),
            graph_ordinal: json!(row.graph_ordinal),
            event_at: json!(row.at),
            pattern: cell(&row.pattern)?,
            process_count: json!(row.processes.len()),
            resource_count: json!(row.resources.len()),
            victim_count: json!(row.processes.iter().filter(|process| process.victim).count()),
            detail_state: detail.state,
            detail_sha256: detail.sha256,
            details: detail.value,
        })
    }
}

fn deadlock_details(row: &DeadlockEvent, much: Shown) -> Result<Value> {
    let mut processes = serde_json::to_value(&row.processes)
        .map_err(|_| locate_error!(invalid(), "evidence.deadlock_projection.processes_serialize"))?;
    for (process, native) in processes
        .as_array_mut()
        .ok_or_else(|| locate_error!(invalid(), "evidence.deadlock_projection.processes_shape"))?
        .iter_mut()
        .zip(&row.processes)
    {
        process["statement"] = native.statement.as_deref().map_or(Value::Null, |text| text_in_details(text, much));
    }
    Ok(json!({"processes":processes,"resources":row.resources}))
}

struct Detail {
    state: Value,
    sha256: Value,
    value: Value,
}

impl Detail {
    fn is_inline(&self) -> bool {
        !self.value.is_null()
    }
}

fn detail(details: Value) -> Result<Detail> {
    if !(details.is_object() || details.is_array()) {
        return Err(locate_error!(invalid(), "evidence.row_preparation.detail_shape"));
    }
    let bytes = serde_json::to_vec(&details)
        .map_err(|_| locate_error!(invalid(), "evidence.row_preparation.detail_serialize"))?;
    let inline = bytes.len() <= MAX_INLINE_DETAIL_BYTES;
    Ok(Detail {
        state: json!(if inline { "inline" } else { "recovery-object" }),
        sha256: json!(digest(&bytes)),
        value: if inline { details } else { Value::Null },
    })
}
fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests {
    use super::{MAX_INLINE_DETAIL_BYTES, NativeFact, digest, json};

    #[test]
    fn native_detail_boundary_uses_serialized_bytes_and_preserves_the_full_digest() {
        let overhead = serde_json::to_vec(&json!({"data":""})).unwrap().len();
        for len in [MAX_INLINE_DETAIL_BYTES, MAX_INLINE_DETAIL_BYTES + 1] {
            let details = json!({"data":"a".repeat(len-overhead)});
            let tagged = json!({"kind":"sample","data":details});
            let projected = NativeFact::from_tagged(&tagged, "source", "key").unwrap();
            assert_eq!(projected.detail_sha256, digest(&serde_json::to_vec(&details).unwrap()));
            if len == MAX_INLINE_DETAIL_BYTES {
                assert_eq!(projected.detail_state, "inline");
                assert_eq!(projected.details, details);
            } else {
                assert_eq!(projected.detail_state, "recovery-object");
                assert!(projected.details.is_null());
            }
        }
        assert!(NativeFact::from_tagged(&json!({"kind":"sample","data":false}), "source", "key").is_err());
    }
}
