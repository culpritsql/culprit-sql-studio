//! Preserve the export byte for byte, including escapes, metadata, availability and the line ending.
use super::*;
use culprit_model::plan::DefinitionPayload;
use culprit_protocol::query_definitions::PlanDefinition;
use serde_json::value::RawValue;

pub(super) struct SealedLine {
    prefix: String,
    body: Option<String>,
    suffix: String,
}

impl SealedLine {
    pub(super) fn split(line: String, bodies: &mut BTreeMap<String, Vec<u8>>) -> Result<Self> {
        let Some(text) = complete_text(&line)? else {
            return Ok(Self { prefix: line, body: None, suffix: String::new() });
        };
        let key = digest(text.as_bytes());
        let start = text.as_ptr().addr() - line.as_ptr().addr();
        let end = start + text.len();
        bodies.entry(key.clone()).or_insert_with(|| text.as_bytes().to_vec());
        Ok(Self { prefix: line[..start].to_owned(), body: Some(key), suffix: line[end..].to_owned() })
    }

    pub(super) fn locate(self, locations: &BTreeMap<String, BodyLocation>) -> Result<PlanLine> {
        let body = self
            .body
            .map(|key| {
                locations.get(&key).cloned().ok_or_else(|| locate_error!(integrity(), "delivery.plan_body.unassigned"))
            })
            .transpose()?;
        Ok(PlanLine { prefix: self.prefix, body, suffix: self.suffix })
    }
}

/// Each RawValue borrows its original JSON slice. A matching string elsewhere in the row cannot select the body.
fn complete_text(line: &str) -> Result<Option<&str>> {
    let mut field = line;
    for name in PlanDefinition::PAYLOAD_POINTER.split('/').skip(1) {
        field = member(field, name)?;
    }
    let payload: DefinitionPayload =
        serde_json::from_str(field).map_err(|_| locate_error!(integrity(), "delivery.plan_body.encoding"))?;
    if !payload.is_valid() {
        return Err(locate_error!(integrity(), "delivery.plan_body.invalid"));
    }
    if payload.is_available() && !payload.is_cut() { Ok(Some(member(field, "text")?)) } else { Ok(None) }
}

fn member<'a>(json: &'a str, name: &str) -> Result<&'a str> {
    let fields: BTreeMap<&str, &RawValue> =
        serde_json::from_str(json).map_err(|_| locate_error!(integrity(), "delivery.plan_body.envelope"))?;
    fields.get(name).map(|value| value.get()).ok_or_else(|| locate_error!(integrity(), "delivery.plan_body.field"))
}
