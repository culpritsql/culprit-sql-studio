//! All references retain their preview and native locator. A source may additionally opt
//! its independent query and plan definitions into complete, bounded analytical storage.

mod body;

use self::body::Body;
use super::schema::{ProjectedRow, activity::Activity, capture::DefinitionInventory, cell};
use culprit_model::{
    Result,
    error_detail::DeliveryProblem,
    locate_error,
    plan::{DefinitionPayload, REDACTION_VERSION, digest},
};
use culprit_protocol::{
    CollectionBudget, DecodedProjection as Decoded, DefinitionReference, EvidenceGapReason, QueryHistoryDescription,
    TelemetryStream,
    activity::{ACTIVITY_RECORD_POINTER, ACTIVITY_TEXTS, ActivityPoint},
};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

const MAX_PREVIEW_BYTES: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayloadRetention {
    Preview,
    VersionedQuery,
    VersionedPlan,
}

impl PayloadRetention {
    /// The original source fixes the encoding, including when a delivery is retried.
    pub fn for_stream(stream: TelemetryStream, history: Option<&QueryHistoryDescription>) -> Self {
        if !history.is_some_and(QueryHistoryDescription::uses_versioned_definitions) {
            return Self::Preview;
        }
        match stream {
            TelemetryStream::QueryDefinitions => Self::VersionedQuery,
            TelemetryStream::PlanDefinitions => Self::VersionedPlan,
            _ => Self::Preview,
        }
    }

    fn body_limit(self) -> Option<usize> {
        let limits = CollectionBudget::upper_limits();
        match self {
            Self::Preview => None,
            Self::VersionedQuery => Some(limits.max_sql_bytes as usize),
            Self::VersionedPlan => Some(limits.max_plan_bytes as usize),
        }
    }
}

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
    pub fn prepare<'a>(
        document: &mut Value,
        fields: impl Iterator<Item = DefinitionReference<'a>>,
        retention: PayloadRetention,
    ) -> Result<Self> {
        let mut references = Vec::new();
        for field in fields {
            let mut public = payload_reference(field.payload, retention)?;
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
    /// Only a single prepared SQL reference may replace the original text of the activity row.
    /// The public facts and the separately published inventory must contain the same reference.
    pub(super) fn activity_facts<Session, Lock>(&self, row: &ActivityPoint<Session, Lock>) -> Result<Value>
    where
        ActivityPoint<Session, Lock>: serde::Serialize,
    {
        let [reference] = self.references.as_slice() else {
            return Err(locate_error!(invalid(), "evidence.projection.activity.cardinality"));
        };
        let text = activity_text(&reference.location)
            .ok_or_else(|| locate_error!(invalid(), "evidence.projection.activity.reference"))?;
        let mut facts = cell(row)?;
        *facts.pointer_mut(text).ok_or_else(|| locate_error!(invalid(), "evidence.projection.activity.statement"))? =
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

fn payload_reference(payload: &DefinitionPayload, retention: PayloadRetention) -> Result<Value> {
    if retention != PayloadRetention::Preview && !payload.is_valid() {
        return Err(locate_error!(invalid(), "evidence.payload_reference.integrity"));
    }
    let Value::Object(mut reference) = cell(payload)? else {
        return Err(locate_error!(invalid(), "evidence.payload_reference.object"));
    };
    if let Some(text) = reference.remove("text") {
        let text = text.as_str().ok_or_else(|| locate_error!(invalid(), "evidence.payload_reference.text"))?;
        reference.extend(preview(text));
        if let Some(limit) = retention.body_limit()
            && text.len() > MAX_PREVIEW_BYTES
        {
            reference.insert("body".into(), cell(&Body::prepare(text, limit)?)?);
        }
    }
    Ok(Value::Object(reference))
}

fn preview_text(text: &str) -> &str {
    let mut end = text.len().min(MAX_PREVIEW_BYTES);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn preview(text: &str) -> Map<String, Value> {
    shown(text, preview_text(text))
}

fn shown(text: &str, beginning: &str) -> Map<String, Value> {
    Map::from_iter([
        ("bytes".to_owned(), json!(text.len())),
        ("preview".to_owned(), json!(beginning)),
        ("preview_truncated".to_owned(), json!(beginning.len() < text.len())),
    ])
}

/// How much a row shows of each of its texts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Shown {
    Whole,
    Beginning,
}

/// A text inside the details of a row, with the digest of all of it.
pub(super) fn text_in_details(text: &str, much: Shown) -> Value {
    let mut reference = match much {
        Shown::Whole => shown(text, text),
        Shown::Beginning => preview(text),
    };
    reference.insert("sha256".to_owned(), json!(digest(text.as_bytes())));
    reference.insert("redaction_version".to_owned(), json!(REDACTION_VERSION));
    Value::Object(reference)
}

/// The same text as it was. `None` if the row has only its beginning.
pub(super) fn whole_text(reference: &Value) -> Result<Option<&str>> {
    let part = |name| reference.get(name).ok_or_else(|| locate_error!(invalid()));
    let text = part("preview")?.as_str().ok_or_else(|| locate_error!(invalid()))?;
    let is_cut = part("preview_truncated")?.as_bool().ok_or_else(|| locate_error!(invalid()))?;
    let bytes = part("bytes")?.as_u64().ok_or_else(|| locate_error!(invalid()))?;
    if is_cut != ((text.len() as u64) < bytes) || !is_cut && *part("sha256")? != digest(text.as_bytes()) {
        return Err(locate_error!(invalid()));
    }
    Ok((!is_cut).then_some(text))
}

/// Distinct pointers into one logical row. The native receipt is
/// still checked after the native decoder rebuilds and validates the record.
pub struct PayloadInventory<'row> {
    values: &'row Map<String, Value>,
    pointers: BTreeMap<&'row str, &'row Value>,
    retention: PayloadRetention,
}

impl<'row> PayloadInventory<'row> {
    pub fn from_row(values: &'row Map<String, Value>, retention: PayloadRetention) -> Result<Self> {
        let mut pointers = BTreeMap::new();
        for reference in references(values)? {
            let pointer = reference.get("pointer").and_then(Value::as_str).ok_or_else(|| locate_error!(invalid()))?;
            if reference.get("body").is_some() && retention == PayloadRetention::Preview {
                return Err(locate_error!(invalid()));
            }
            if pointers.insert(pointer, reference).is_some() {
                return Err(locate_error!(invalid()));
            }
        }
        Ok(Self { values, pointers, retention })
    }

    pub(super) fn values(&self) -> &'row Map<String, Value> {
        self.values
    }

    pub(super) fn definition(&self, pointer: &str) -> Result<Decoded<DefinitionPayload>> {
        if self.pointers.len() != 1 {
            return Err(locate_error!(invalid()));
        }
        restore(self.pointers.get(pointer).ok_or_else(|| locate_error!(invalid()))?, self.retention)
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
            let payload = match restore(reference, self.retention)? {
                Decoded::Record(payload) => payload,
                Decoded::Unavailable(reason) => return Ok(Decoded::Unavailable(reason)),
            };
            *target = serde_json::to_value(payload).map_err(|_| locate_error!(invalid()))?;
        }
        Ok(Decoded::Record(Box::new(details)))
    }

    pub(super) fn activity_facts(&self) -> Result<Decoded<Value>> {
        let facts = Activity::read(self.values).activity_facts.value()?;
        if self.pointers.len() != 1 || self.pointers.keys().any(|pointer| activity_text(pointer).is_none()) {
            return Err(locate_error!(invalid()));
        }
        self.restore_details(facts, ACTIVITY_RECORD_POINTER)
    }
    pub fn validate<'a>(&self, fields: impl Iterator<Item = DefinitionReference<'a>>) -> Result<()> {
        let expected = fields.map(|field| field.pointer).collect::<BTreeSet<_>>();
        if !expected.iter().map(|pointer| pointer.as_ref()).eq(self.pointers.keys().copied()) {
            return Err(locate_error!(invalid()));
        }
        Ok(())
    }
}

/// The place of a text in an activity row, if a row can have one there.
fn activity_text(pointer: &str) -> Option<&str> {
    let place = pointer.strip_prefix(ACTIVITY_RECORD_POINTER)?;
    ACTIVITY_TEXTS.contains(&place.strip_prefix('/')?).then_some(place)
}

fn references(values: &Map<String, Value>) -> Result<&[Value]> {
    DefinitionInventory::read(values)
        .definition_payloads
        .value()?
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| locate_error!(invalid()))
}

/// Charge the exact declared expansion before decoding any compressed bytes. The
/// decoder independently enforces this length and rejects trailing data.
pub(super) fn expanded_bytes(stream: TelemetryStream, values: &Map<String, Value>) -> Result<u64> {
    if !matches!(stream, TelemetryStream::QueryDefinitions | TelemetryStream::PlanDefinitions) {
        return Ok(0);
    }
    match references(values)? {
        [reference] if reference["body"].get("chunks").is_some() => {
            reference["bytes"].as_u64().ok_or_else(|| locate_error!(invalid()))
        }
        _ => Ok(0),
    }
}

fn restore(reference: &Value, retention: PayloadRetention) -> Result<Decoded<DefinitionPayload>> {
    let mut payload = reference.as_object().cloned().ok_or_else(|| locate_error!(invalid()))?;
    payload.remove("pointer");
    if payload.get("state").and_then(Value::as_str) == Some("available") {
        let Some(text) = restore_text(&mut payload, retention)? else {
            return Ok(Decoded::Unavailable(EvidenceGapReason::DetailInRecovery));
        };
        if payload.insert("text".into(), Value::String(text)).is_some() {
            return Err(locate_error!(invalid()));
        }
    }
    match serde_json::from_value::<DefinitionPayload>(Value::Object(payload)) {
        Ok(payload) if payload.is_valid() => Ok(Decoded::Record(Box::new(payload))),
        _ if retention == PayloadRetention::Preview => {
            Ok(Decoded::Unavailable(EvidenceGapReason::NativeRepresentationRequired))
        }
        _ => Err(locate_error!(invalid())),
    }
}

fn restore_text(payload: &mut Map<String, Value>, retention: PayloadRetention) -> Result<Option<String>> {
    let truncated = payload
        .remove("preview_truncated")
        .and_then(|value| value.as_bool())
        .ok_or_else(|| locate_error!(invalid()))?;
    let bytes = payload
        .remove("bytes")
        .and_then(|value| value.as_u64())
        .and_then(|bytes| usize::try_from(bytes).ok())
        .ok_or_else(|| locate_error!(invalid()))?;
    let Some(Value::String(prefix)) = payload.remove("preview") else {
        return Err(locate_error!(invalid()));
    };
    if truncated != (bytes > MAX_PREVIEW_BYTES)
        || prefix.len() > MAX_PREVIEW_BYTES
        || (!truncated && prefix.len() != bytes)
    {
        return Err(locate_error!(invalid()));
    }
    if !truncated {
        return Ok(Some(prefix));
    }
    let Some(limit) = retention.body_limit() else { return Ok(None) };
    let body = payload.remove("body").ok_or_else(|| locate_error!(invalid()))?;
    let body: Body = serde_json::from_value(body).map_err(|_| locate_error!(invalid()))?;
    let text = body.restore(bytes, limit)?;
    if text.as_deref().is_some_and(|text| preview_text(text) != prefix) {
        return Err(locate_error!(invalid()));
    }
    Ok(text)
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests;
