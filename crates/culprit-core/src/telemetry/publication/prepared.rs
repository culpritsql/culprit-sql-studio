//! Target representation only: native recovery records remain unchanged and own every full payload.

use culprit_mssql::resources::performance::PERFORMANCE_COUNTER_PROFILE_PROPERTY;

use culprit_model::{plan::REDACTION_VERSION, resources::ResourceMetricSample};
use culprit_protocol::{CollectionStatus, CollectionTarget, DeadlockEvent};
mod mssql;
pub(crate) use mssql::MssqlPreparedFact;
mod postgres;
use crate::telemetry::*;
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_model::plan::digest;
pub(crate) use postgres::prepare_publication as prepare_postgres_publication;
use serde_json::{Value, json};

const MAX_PREVIEW_BYTES: usize = 1024;
const MAX_INLINE_DETAIL_BYTES: usize = 128 * 1024;

pub fn prepare(input: &mut Value, record: &TelemetryRecord, target: &CollectionTarget) -> Result<()> {
    input["_projection"] = json!({"payloads":[]});
    for field in record.definition_payloads() {
        let pointer = field.pointer;
        let payload = input
            .pointer_mut(pointer.as_ref())
            .ok_or_else(|| locate_error!(invalid(), "evidence.row_preparation.payload_pointer"))?;
        let mut reference = payload_reference(payload)?;
        reference["pointer"] = json!(pointer);
        *payload = reference.clone();
        input["_projection"]["payloads"]
            .as_array_mut()
            .ok_or_else(|| locate_error!(invalid(), "evidence.row_preparation.payload_inventory"))?
            .push(reference);
    }
    match record {
        TelemetryRecord::CollectorConnection(row) => {
            let (status, stop) = match &row.original_status {
                Some(CollectionStatus::Complete) => (json!("complete"), Value::Null),
                Some(CollectionStatus::Incomplete(stop)) => (json!("incomplete"), json!(stop)),
                None => (Value::Null, Value::Null),
            };
            input["_projection"]["original_status"] = status;
            input["_projection"]["original_stop"] = stop;
            input["_projection"]["connection_outcome"] = json!(row.connection_outcome());
            input["_projection"]["ordered_collector_clocks"] = json!(row.ordered_collector_clocks());
        }
        TelemetryRecord::DerivedIncident(_)
        | TelemetryRecord::DerivedFinding(_)
        | TelemetryRecord::DerivedChange(_) => {
            let details = input["record"]["data"].clone();
            let bytes = serde_json::to_vec(&details)
                .map_err(|_| locate_error!(invalid(), "evidence.row_preparation.derived_detail_serialize"))?;
            if bytes.len() > culprit_protocol::derived_diagnosis::MAX_DERIVED_RECORD_BYTES {
                return Err(locate_error!(DeliveryProblem::Capacity.error()));
            }
            let description: culprit_protocol::derived_diagnosis::DerivedDiagnosisDescription = serde_json::from_value(
                input
                    .pointer("/_culprit/derived")
                    .ok_or_else(|| locate_error!(invalid(), "evidence.row_preparation.derived_context"))?
                    .clone(),
            )
            .map_err(|_| locate_error!(invalid(), "evidence.row_preparation.derived_context_decode"))?;
            input["_projection"]["output_limitations"] =
                json!(culprit_model::i18n::scope("en", || description.limitations()));
            input["_projection"]["detail_state"] = json!("retained");
            input["_projection"]["detail_sha256"] = json!(digest(&bytes));
            input["_projection"]["details"] = details;
        }
        TelemetryRecord::ResourceSample(row) => {
            let measurement = row.analytical_measurement();
            input["_projection"]["resource_sample"] = json!({
                "at": measurement.at,
                "data_io_accounting": measurement.data_io_accounting,
                "replica_id": measurement.replica_id,
                "replica_role": measurement.replica_role,
                "metrics": resource_metrics(&measurement.metrics, target)?,
                "native_sample": match row {
                    ResourceSampleRecord::ManagedInstance(_) => json!(row),
                    ResourceSampleRecord::Portable(_) => Value::Null,
                },
            });
        }
        TelemetryRecord::Activity(_) => input["_projection"]["activity"] = input["record"]["data"].clone(),
        TelemetryRecord::Operational(row) => operational(input, row)?,
        TelemetryRecord::Replication(row) => fact(input, &row.fact.key())?,
        TelemetryRecord::Tuning(row) => fact(input, &row.fact.key())?,
        TelemetryRecord::ObjectDefinition(row) => fact(input, &row.key)?,
        TelemetryRecord::Deadlock(row) => deadlock(input, row)?,
        _ => (),
    }
    Ok(())
}

fn resource_metrics(metrics: &[ResourceMetricSample], target: &CollectionTarget) -> Result<Value> {
    let values = metrics
        .iter()
        .map(|metric| {
            let mut value = serde_json::to_value(metric)
                .map_err(|_| locate_error!(invalid(), "evidence.row_preparation.resource_metric_serialize"))?;
            value["describes_subject"] = json!(metric.describes_subject(target.measurement_scope()));
            Ok(value)
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(Value::Array(values))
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
fn fact(input: &mut Value, key: &str) -> Result<()> {
    input["_projection"]["fact_key"] = json!(key);
    let (fact_kind, details) = tagged_payload(&input["record"]["data"]["fact"])?;
    input["_projection"]["fact_kind"] = json!(fact_kind);
    detail(input, details)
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
fn operational(input: &mut Value, row: &crate::Observation) -> Result<()> {
    use crate::ObservationBody;
    if let Some(fact) = row.body.engine_fact() {
        fact.prepare_publication(input)?;
    }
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
    input["_projection"]["fact_key"] = json!(&row.key);
    input["_projection"]["envelope"] = if row.identity.is_none() && row.window.is_none() && row.coverage.is_none() {
        Value::Null
    } else {
        json!({"identity": &row.identity, "window": &row.window, "coverage": &row.coverage})
    };
    let (fact_kind, details) = tagged_payload(&input["record"]["data"]["body"])?;
    input["_projection"]["fact_kind"] = json!(fact_kind);
    detail(input, details)
}
fn deadlock(input: &mut Value, row: &DeadlockEvent) -> Result<()> {
    input["_projection"]["process_count"] = json!(row.processes.len());
    input["_projection"]["resource_count"] = json!(row.resources.len());
    input["_projection"]["victim_count"] = json!(row.processes.iter().filter(|process| process.victim).count());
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
    detail(input, json!({"processes":processes,"resources":row.resources}))
}
fn detail(input: &mut Value, details: Value) -> Result<()> {
    if !(details.is_object() || details.is_array()) {
        return Err(locate_error!(invalid(), "evidence.row_preparation.detail_shape"));
    }
    let bytes = serde_json::to_vec(&details)
        .map_err(|_| locate_error!(invalid(), "evidence.row_preparation.detail_serialize"))?;
    let inline = bytes.len() <= MAX_INLINE_DETAIL_BYTES;
    input["_projection"]["detail_state"] = json!(if inline { "inline" } else { "recovery-object" });
    input["_projection"]["detail_sha256"] = json!(digest(&bytes));
    input["_projection"]["details"] = if inline { details } else { Value::Null };
    Ok(())
}
fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
