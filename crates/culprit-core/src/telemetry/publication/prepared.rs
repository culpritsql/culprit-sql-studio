//! Target representation only: native recovery records remain unchanged and own every full payload.

use culprit_mssql::resources::performance::PERFORMANCE_COUNTER_PROFILE_PROPERTY;

use culprit_evidence::analytical::schema::{ProjectedRow, capture::DefinitionInventory, facts};
use culprit_model::plan::REDACTION_VERSION;
use culprit_protocol::DeadlockEvent;
mod mssql;
pub(crate) use mssql::MssqlPreparedFact;
mod postgres;
use crate::telemetry::{
    MssqlCurrentExecutionProfilePoint, MssqlReadableSecondaryRecoveryPoint, MssqlWorkerStarvationPoint,
    PostgresReadableSecondaryRecoveryPoint, SourceReadExecutionScope, SourceReadQuestion, TelemetryRecord,
};
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_model::plan::digest;
pub(crate) use postgres::prepare_publication as prepare_postgres_publication;
use serde_json::{Value, json};

const MAX_PREVIEW_BYTES: usize = 1024;
const MAX_INLINE_DETAIL_BYTES: usize = 128 * 1024;

/// Opaque detail references are assembled with the native row. A projector
/// that replaces a private subtree must withdraw its locators before publication.
pub(crate) struct PreparedNative {
    pub(super) document: Value,
    references: Vec<Reference>,
}

struct Reference {
    location: std::borrow::Cow<'static, str>,
    public: Value,
}

impl PreparedNative {
    pub(super) fn from_record(record: &TelemetryRecord) -> Result<Self> {
        let mut document = match record {
            TelemetryRecord::Activity(_)
            | TelemetryRecord::Operational(_)
            | TelemetryRecord::Replication(_)
            | TelemetryRecord::Tuning(_)
            | TelemetryRecord::ObjectDefinition(_) => json!({"record": super::columns::cell(record)?}),
            _ => Value::Null,
        };
        let mut references = Vec::new();
        for field in record.definition_payloads() {
            let mut public = payload_reference(&mut super::columns::cell(field.payload)?)?;
            public["pointer"] = json!(field.pointer);
            if !document.is_null() {
                let payload = document
                    .pointer_mut(field.pointer.as_ref())
                    .ok_or_else(|| locate_error!(invalid(), "evidence.row_preparation.payload_pointer"))?;
                *payload = public.clone();
            }
            references.push(Reference { location: field.pointer, public });
        }
        Ok(Self { document, references })
    }

    pub(super) fn withhold_subtree(&mut self, root: &str) {
        self.references.retain(|reference| {
            let location = reference.location.as_ref();
            location != root && !location.strip_prefix(root).is_some_and(|suffix| suffix.starts_with('/'))
        });
    }

    pub(super) fn finish(self, output: &mut ProjectedRow) -> Result<()> {
        let payloads = self.references.into_iter().map(|reference| reference.public).collect();
        DefinitionInventory { definition_payloads: Value::Array(payloads) }.append_to(output)
    }
}

fn payload_reference(payload: &mut Value) -> Result<Value> {
    let reference =
        payload.as_object_mut().ok_or_else(|| locate_error!(invalid(), "evidence.payload_reference.object"))?;
    if let Some(text) = reference.remove("text") {
        let text = text.as_str().ok_or_else(|| locate_error!(invalid(), "evidence.payload_reference.text"))?;
        reference.insert("bytes".into(), json!(text.len()));
        reference.insert("preview".into(), json!(preview(text)));
        reference.insert("preview_truncated".into(), json!(text.len() > MAX_PREVIEW_BYTES));
    }
    Ok(Value::Object(std::mem::take(reference)))
}
fn preview(text: &str) -> &str {
    let mut end = text.len().min(MAX_PREVIEW_BYTES);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

pub(super) fn fact(input: &Value, source: &str, key: &str, output: &mut ProjectedRow) -> Result<()> {
    let (kind, details) = tagged_payload(&input["record"]["data"]["fact"])?;
    let detail = detail(details)?;
    facts::NativeFact {
        native_source: json!(source),
        fact_kind: json!(kind),
        fact_key: json!(key),
        detail_state: detail.state,
        detail_sha256: detail.sha256,
        details: detail.value,
    }
    .append_to(output)
}

fn tagged_payload(tagged: &Value) -> Result<(String, Value)> {
    let kind = tagged
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| locate_error!(invalid(), "evidence.tagged_payload.kind"))?;
    if kind == "engine" {
        let engine = tagged
            .pointer("/data/engine")
            .and_then(Value::as_str)
            .ok_or_else(|| locate_error!(invalid(), "evidence.tagged_payload.engine"))?;
        let inner_kind = tagged
            .pointer("/data/fact/kind")
            .and_then(Value::as_str)
            .ok_or_else(|| locate_error!(invalid(), "evidence.tagged_payload.engine_fact_kind"))?;
        let details = tagged
            .pointer("/data/fact/data")
            .ok_or_else(|| locate_error!(invalid(), "evidence.tagged_payload.engine_fact_data"))?
            .clone();
        Ok((format!("{engine}:{inner_kind}"), details))
    } else {
        let details =
            tagged.get("data").ok_or_else(|| locate_error!(invalid(), "evidence.tagged_payload.data"))?.clone();
        Ok((kind.to_owned(), details))
    }
}
pub(super) fn operational(
    native: &mut PreparedNative,
    row: &crate::Observation,
    output: &mut ProjectedRow,
) -> Result<()> {
    use crate::ObservationBody;
    if let Some(fact) = row.body.engine_fact() {
        fact.prepare_publication(native)?;
    }
    let input = &mut native.document;
    if let ObservationBody::CounterSet(sample) = &row.body
        && culprit_mssql::publication_references::uses_database_performance_identity(
            sample.properties.get(PERFORMANCE_COUNTER_PROFILE_PROPERTY).map(String::as_str),
        )
    {
        *input
            .pointer_mut("/record/data/body/data/identity")
            .ok_or_else(|| locate_error!(invalid(), "evidence.operational_projection.counter_identity"))? =
            culprit_mssql::publication_references::database_reference(
                &sample.identity,
                crate::telemetry::catalog::local_time,
            )?;
    }
    if let ObservationBody::DiagnosticRevision(revision) = &row.body {
        // The authenticated recovery description owns every original native scope. This opaque reference also
        // preserves older replica epochs without duplicating private database or compute-member identity.
        *input
            .pointer_mut("/record/data/body/data/episode/scope")
            .ok_or_else(|| locate_error!(invalid(), "evidence.operational_projection.diagnostic_scope"))? =
            json!({"key": revision.episode.scope.key()?});
        let stages = revision
            .episode
            .source_reads
            .iter()
            .map(|stage| super::investigations::source_stage(&revision.episode, stage))
            .collect::<Result<Vec<_>>>()?;
        *input
            .pointer_mut("/record/data/body/data/episode/source_reads")
            .ok_or_else(|| locate_error!(invalid(), "evidence.operational_projection.source_reads"))? =
            Value::Array(stages);
        if let Some(investigation) = &revision.investigation {
            *input
                .pointer_mut("/record/data/body/data/investigation")
                .ok_or_else(|| locate_error!(invalid(), "evidence.operational_projection.investigation"))? =
                super::investigations::event(investigation)?;
        }
    }
    let envelope = if row.identity.is_none() && row.window.is_none() && row.coverage.is_none() {
        Value::Null
    } else {
        json!({"identity": &row.identity, "window": &row.window, "coverage": &row.coverage})
    };

    let (kind, details) = tagged_payload(&input["record"]["data"]["body"])?;
    let detail = detail(details)?;
    facts::Operational {
        native_source: super::columns::cell(&row.source)?,
        measurement_scope: super::columns::cell(&row.scope)?,
        fact_kind: json!(kind),
        fact_key: json!(row.key),
        observation_envelope: envelope,
        detail_state: detail.state,
        detail_sha256: detail.sha256,
        details: detail.value,
    }
    .append_to(output)
}
pub(super) fn deadlock(row: &DeadlockEvent, output: &mut ProjectedRow) -> Result<()> {
    let mut processes = serde_json::to_value(&row.processes)
        .map_err(|_| locate_error!(invalid(), "evidence.deadlock_projection.processes_serialize"))?;
    for (process, native) in processes
        .as_array_mut()
        .ok_or_else(|| locate_error!(invalid(), "evidence.deadlock_projection.processes_shape"))?
        .iter_mut()
        .zip(&row.processes)
    {
        process["statement"] = match &native.statement {
            Some(text) => json!({"sha256":digest(text.as_bytes()), "bytes":text.len(), "preview":preview(text),
                "preview_truncated":text.len()>MAX_PREVIEW_BYTES, "redaction_version":REDACTION_VERSION}),
            None => Value::Null,
        };
    }
    let detail = detail(json!({"processes":processes,"resources":row.resources}))?;
    facts::Deadlock {
        event_position: json!(row.position),
        file_id: json!(row.file_id),
        file_offset: json!(row.file_offset),
        graph_ordinal: json!(row.graph_ordinal),
        event_at: json!(row.at),
        pattern: super::columns::cell(&row.pattern)?,
        process_count: json!(row.processes.len()),
        resource_count: json!(row.resources.len()),
        victim_count: json!(row.processes.iter().filter(|process| process.victim).count()),
        detail_state: detail.state,
        detail_sha256: detail.sha256,
        details: detail.value,
    }
    .append_to(output)
}

struct Detail {
    state: Value,
    sha256: Value,
    value: Value,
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
    use super::{PreparedNative, Reference};
    use culprit_evidence::analytical::schema::ProjectedRow;
    use serde_json::{Value, json};

    #[test]
    fn withholding_a_private_focus_keeps_sibling_locators_and_their_order() {
        let paths = ["/statement", "/focus", "/focus/activity/plan", "/focus_key", "/work/focus"];
        let references = paths
            .into_iter()
            .map(|location| Reference { location: location.into(), public: json!({"pointer":location}) })
            .collect();
        let mut native = PreparedNative { document: Value::Null, references };
        native.withhold_subtree("/focus");
        native.withhold_subtree("/focus");
        let mut row = ProjectedRow::default();
        native.finish(&mut row).unwrap();
        assert_eq!(
            row.get("DefinitionPayloads").unwrap(),
            &json!([
                {"pointer":"/statement"}, {"pointer":"/focus_key"}, {"pointer":"/work/focus"},
            ])
        );
    }
}
