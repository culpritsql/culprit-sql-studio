//! Public references contain a bounded preview and a locator in the authenticated native row.
//! Readback can only restore complete payloads at the exact locations the native decoder declares.

use super::schema::{ProjectedRow, activity::Activity, capture::DefinitionInventory, cell};
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error, plan::DefinitionPayload};
use culprit_protocol::{
    DecodedProjection as Decoded, DefinitionReference, EvidenceGapReason,
    activity::{ACTIVITY_STATEMENT_POINTER, ActivityPoint},
};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

const MAX_PREVIEW_BYTES: usize = 1024;

/// The public reference list retains native field order. Withdraw locators
/// for any private subtree before attaching the inventory to a projected row.
pub struct PreparedPayloads {
    references: Vec<Reference>,
}

struct Reference {
    location: std::borrow::Cow<'static, str>,
    public: Value,
}

impl PreparedPayloads {
    pub fn prepare<'a>(document: &mut Value, fields: impl Iterator<Item = DefinitionReference<'a>>) -> Result<Self> {
        let mut references = Vec::new();
        for field in fields {
            let mut public = payload_reference(field.payload)?;
            public["pointer"] = json!(field.pointer);
            if !document.is_null() {
                let payload = document
                    .pointer_mut(field.pointer.as_ref())
                    .ok_or_else(|| locate_error!(invalid(), "evidence.row_preparation.payload_pointer"))?;
                *payload = public.clone();
            }
            references.push(Reference { location: field.pointer, public });
        }
        Ok(Self { references })
    }
    /// Only a single prepared SQL reference may replace the original activity statement.
    /// The public facts and the separately published inventory must contain the same reference.
    pub(super) fn activity_facts<Session, Lock>(&self, row: &ActivityPoint<Session, Lock>) -> Result<Value>
    where
        ActivityPoint<Session, Lock>: serde::Serialize,
    {
        let [reference] = self.references.as_slice() else {
            return Err(locate_error!(invalid(), "evidence.projection.activity.cardinality"));
        };
        if reference.location != ACTIVITY_STATEMENT_POINTER {
            return Err(locate_error!(invalid(), "evidence.projection.activity.reference"));
        }
        let mut facts = cell(row)?;
        *facts
            .get_mut("statement")
            .ok_or_else(|| locate_error!(invalid(), "evidence.projection.activity.statement"))? =
            reference.public.clone();
        Ok(facts)
    }
    pub fn withhold_subtree(&mut self, root: &str) {
        self.references.retain(|reference| {
            let location = reference.location.as_ref();
            location != root && !location.strip_prefix(root).is_some_and(|suffix| suffix.starts_with('/'))
        });
    }

    pub fn append_to(self, output: &mut ProjectedRow) -> Result<()> {
        let payloads = self.references.into_iter().map(|reference| reference.public).collect();
        DefinitionInventory { definition_payloads: Value::Array(payloads) }.append_to(output)
    }
}

fn payload_reference(payload: &DefinitionPayload) -> Result<Value> {
    let Value::Object(mut reference) = cell(payload)? else {
        return Err(locate_error!(invalid(), "evidence.payload_reference.object"));
    };
    if let Some(text) = reference.remove("text") {
        let text = text.as_str().ok_or_else(|| locate_error!(invalid(), "evidence.payload_reference.text"))?;
        reference.extend(preview(text));
    }
    Ok(Value::Object(reference))
}

pub(super) fn preview(text: &str) -> Map<String, Value> {
    let mut end = text.len().min(MAX_PREVIEW_BYTES);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    Map::from_iter([
        ("bytes".to_owned(), json!(text.len())),
        ("preview".to_owned(), json!(&text[..end])),
        ("preview_truncated".to_owned(), json!(text.len() > MAX_PREVIEW_BYTES)),
    ])
}

/// Distinct pointers into one logical row. The native receipt is
/// still checked after the native decoder rebuilds and validates the record.
pub struct PayloadInventory<'row> {
    values: &'row Map<String, Value>,
    pointers: BTreeMap<&'row str, &'row Value>,
}

impl<'row> PayloadInventory<'row> {
    pub fn from_row(values: &'row Map<String, Value>) -> Result<Self> {
        let references = DefinitionInventory::read(values)
            .definition_payloads
            .value()?
            .as_array()
            .ok_or_else(|| locate_error!(invalid()))?;
        let mut pointers = BTreeMap::new();
        for reference in references {
            let pointer = reference.get("pointer").and_then(Value::as_str).ok_or_else(|| locate_error!(invalid()))?;
            if pointers.insert(pointer, reference).is_some() {
                return Err(locate_error!(invalid()));
            }
        }
        Ok(Self { values, pointers })
    }

    pub(super) fn values(&self) -> &'row Map<String, Value> {
        self.values
    }

    pub(super) fn definition(&self, pointer: &str) -> Result<Decoded<DefinitionPayload>> {
        if self.pointers.len() != 1 {
            return Err(locate_error!(invalid()));
        }
        restore(self.pointers.get(pointer).ok_or_else(|| locate_error!(invalid()))?)
    }

    pub(super) fn restore_details(&self, value: &Value, prefix: &str) -> Result<Decoded<Value>> {
        let mut details = value.clone();
        for (pointer, reference) in &self.pointers {
            let suffix = pointer
                .strip_prefix(prefix)
                .filter(|suffix| suffix.is_empty() || suffix.starts_with('/'))
                .ok_or_else(|| locate_error!(invalid()))?;
            let target = details.pointer_mut(suffix).ok_or_else(|| locate_error!(invalid()))?;
            if *target != **reference {
                return Err(locate_error!(invalid()));
            }
            let payload = match restore(reference)? {
                Decoded::Record(payload) => payload,
                Decoded::Unavailable(reason) => return Ok(Decoded::Unavailable(reason)),
            };
            *target = serde_json::to_value(payload).map_err(|_| locate_error!(invalid()))?;
        }
        Ok(Decoded::Record(Box::new(details)))
    }

    pub(super) fn activity_facts(&self) -> Result<Decoded<Value>> {
        let mut facts = Activity::read(self.values)
            .activity_facts
            .value()?
            .as_object()
            .cloned()
            .ok_or_else(|| locate_error!(invalid()))?;
        let statement = match self.definition(ACTIVITY_STATEMENT_POINTER)? {
            Decoded::Record(statement) => statement,
            Decoded::Unavailable(reason) => return Ok(Decoded::Unavailable(reason)),
        };
        let original = self.pointers.get(ACTIVITY_STATEMENT_POINTER).ok_or_else(|| locate_error!(invalid()))?;
        if facts.get("statement") != Some(*original) {
            return Err(locate_error!(invalid()));
        }
        facts.insert("statement".into(), serde_json::to_value(statement).map_err(|_| locate_error!(invalid()))?);

        Ok(Decoded::Record(Box::new(Value::Object(facts))))
    }
    pub fn validate<'a>(&self, fields: impl Iterator<Item = DefinitionReference<'a>>) -> Result<()> {
        let expected = fields.map(|field| field.pointer).collect::<BTreeSet<_>>();
        if !expected.iter().map(|pointer| pointer.as_ref()).eq(self.pointers.keys().copied()) {
            return Err(locate_error!(invalid()));
        }
        Ok(())
    }
}
fn restore(reference: &Value) -> Result<Decoded<DefinitionPayload>> {
    let mut payload = reference.as_object().cloned().ok_or_else(|| locate_error!(invalid()))?;
    payload.remove("pointer");
    if payload.get("state").and_then(Value::as_str) == Some("available") {
        let truncated = payload
            .remove("preview_truncated")
            .and_then(|value| value.as_bool())
            .ok_or_else(|| locate_error!(invalid()))?;
        if truncated {
            return Ok(Decoded::Unavailable(EvidenceGapReason::DetailInRecovery));
        }
        let text = payload.remove("preview").ok_or_else(|| locate_error!(invalid()))?;
        let bytes = payload.remove("bytes").and_then(|value| value.as_u64()).ok_or_else(|| locate_error!(invalid()))?;
        if text.as_str().is_none_or(|text| text.len() as u64 != bytes) {
            return Err(locate_error!(invalid()));
        }
        payload.insert("text".into(), text);
    }
    Ok(match serde_json::from_value::<DefinitionPayload>(Value::Object(payload)) {
        Ok(payload) if payload.is_valid() => Decoded::Record(Box::new(payload)),
        _ => Decoded::Unavailable(EvidenceGapReason::NativeRepresentationRequired),
    })
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests;
