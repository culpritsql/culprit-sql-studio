//! Reconstruction rules for authenticated analytical projections.

use crate::telemetry::*;
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error};
use culprit_model::{resources::ResourceMetricSample, time::canonical_time};
use culprit_protocol::wait_semantics::WaitCounterObservation;
use culprit_protocol::{DecodedProjection as Decoded, EvidenceGapReason, TelemetryStream};
use serde_json::{Map, Value, json};

mod payloads;
mod queries;

pub fn decode_record(
    source: &CollectionDescription,
    stream: TelemetryStream,
    values: &Map<String, Value>,
) -> Result<Decoded<TelemetryRecord>> {
    let payloads = payloads::references(values)?;
    let native = match stream {
        TelemetryStream::ResourceSamples => Decoded::Record(Box::new(resources(source, values)?)),
        TelemetryStream::WaitCounterSamples => Decoded::Record(Box::new(wait_counter(values)?)),
        TelemetryStream::SettingObservations => Decoded::Record(Box::new(setting(values)?)),
        TelemetryStream::ActivityObservations => activity(values, &payloads)?,
        TelemetryStream::OperationalSamples
        | TelemetryStream::ObjectDefinitions
        | TelemetryStream::ReplicationSamples
        | TelemetryStream::TuningObservations => {
            let mut details = match fact_details(stream, values, &payloads)? {
                Decoded::Record(details) => details,
                Decoded::Unavailable(reason) => return Ok(Decoded::Unavailable(reason)),
            };
            if stream == TelemetryStream::OperationalSamples && text(values, "FactKind")? == "diagnostic-revision" {
                let scope = details.pointer_mut("/episode/scope").ok_or_else(|| locate_error!(invalid()))?;
                let reference = scope.as_object().ok_or_else(|| locate_error!(invalid()))?;
                if reference.len() != 1 {
                    return Err(locate_error!(invalid()));
                }
                let key = reference.get("key").and_then(Value::as_str).ok_or_else(|| locate_error!(invalid()))?;
                let SourceObservation::Diagnostics(description) = &source.observation else {
                    return Err(locate_error!(invalid()));
                };
                let original = description.scope_bindings.get(key).ok_or_else(|| locate_error!(invalid()))?;
                if original.key().map_err(|_| locate_error!(invalid()))? != key {
                    return Err(locate_error!(invalid()));
                }
                *scope = serde_json::to_value(original).map_err(|_| locate_error!(invalid()))?;
            }
            if stream == TelemetryStream::OperationalSamples
                && culprit_mssql::publication_references::is_page_wait(text(values, "FactKind")?)
            {
                source.restore_page_target_reference(&mut details)?;
            }
            if stream == TelemetryStream::OperationalSamples && text(values, "FactKind")? == "counter-set" {
                source.restore_database_counter_reference(&mut details)?;
            }
            fact_record(stream, values, *details)?
        }
        TelemetryStream::DerivedIncidents | TelemetryStream::DerivedFindings | TelemetryStream::DerivedChanges => {
            if text(values, "DetailState")? != "retained" {
                return Err(locate_error!(invalid()));
            }
            let record = serde_json::from_value(json!({
                "stream": stream, "data": values.get("Details").ok_or_else(|| locate_error!(invalid()))?
            }))
            .map_err(|_| locate_error!(invalid()))?;
            if let TelemetryRecord::DerivedFinding(row) = &record {
                row.require_advice_owner(&source.target.engine()).map_err(|_| locate_error!(invalid()))?;
            }
            Decoded::Record(Box::new(record))
        }
        TelemetryStream::CollectorConnections => {
            let record = serde_json::from_value(
                json!({ "stream": stream, "data": values.get("Details").ok_or_else(|| locate_error!(invalid()))? }),
            )
            .map_err(|_| locate_error!(invalid()))?;
            Decoded::Record(Box::new(record))
        }
        TelemetryStream::QueryDefinitions
        | TelemetryStream::PlanDefinitions
        | TelemetryStream::QueryRuntime
        | TelemetryStream::QueryWaits => queries::record(stream, values, &payloads)?,
        _ => return Err(locate_error!(DeliveryProblem::UnsupportedSchema.error())),
    };
    let record = match native {
        Decoded::Record(record) => *record,
        Decoded::Unavailable(reason) => return Ok(Decoded::Unavailable(reason)),
    };
    payloads::validate_inventory(&payloads, &record)?;
    Ok(Decoded::Record(Box::new(record)))
}

fn fact_details(
    stream: TelemetryStream,
    values: &Map<String, Value>,
    references: &payloads::References<'_>,
) -> Result<Decoded<Value>> {
    if text(values, "DetailState")? != "inline" {
        return Ok(Decoded::Unavailable(EvidenceGapReason::DetailInRecovery));
    }
    let engine_fact = text(values, "FactKind")?.contains(':');
    let prefix = match (stream, engine_fact) {
        (TelemetryStream::OperationalSamples, true) => "/record/data/body/data/fact/data",
        (TelemetryStream::OperationalSamples, false) => "/record/data/body/data",
        (_, true) => "/record/data/fact/data/fact/data",
        (_, false) => "/record/data/fact/data",
    };
    payloads::details(values, references, prefix)
}

fn fact_record(
    stream: TelemetryStream,
    values: &Map<String, Value>,
    details: Value,
) -> Result<Decoded<TelemetryRecord>> {
    let fact_kind = text(values, "FactKind")?;
    let tagged = match fact_kind.split_once(':') {
        Some((engine, kind)) => json!({
            "kind": "engine",
            "data": { "engine": engine, "fact": { "kind": kind, "data": details } },
        }),
        None => json!({ "kind": fact_kind, "data": details }),
    };
    let data = if stream == TelemetryStream::OperationalSamples {
        let mut data = json!({
            "source": text(values, "NativeSource")?,
            "scope": text(values, "MeasurementScope")?,
            "body": tagged,
        });
        let key = text(values, "FactKey")?;
        if !key.is_empty() {
            data["key"] = json!(key);
        }
        match values.get("ObservationEnvelope") {
            Some(Value::Null) | None => {}
            Some(Value::Object(envelope)) => {
                for field in ["identity", "window", "coverage"] {
                    if let Some(value) = envelope.get(field)
                        && !value.is_null()
                    {
                        data[field] = value.clone();
                    }
                }
            }
            _ => return Err(locate_error!(invalid())),
        }
        data
    } else {
        let mut data = json!({
            "source": text(values, "NativeSource")?,
            "fact": tagged,
        });
        if !matches!(stream, TelemetryStream::TuningObservations | TelemetryStream::ReplicationSamples) {
            data["key"] = json!(text(values, "FactKey")?);
        }
        if stream == TelemetryStream::ObjectDefinitions {
            data["version"] = json!(text(values, "DefinitionVersion")?);
        }
        data
    };
    Ok(match serde_json::from_value(json!({"stream": stream, "data": data})) {
        Ok(record) => {
            let fact_key = match &record {
                TelemetryRecord::Tuning(observation) => Some(observation.fact.key()),
                TelemetryRecord::Replication(observation) => Some(observation.fact.key()),
                _ => None,
            };
            if let Some(key) = fact_key
                && key != text(values, "FactKey")?
            {
                return Err(locate_error!(invalid()));
            }
            Decoded::Record(Box::new(record))
        }
        Err(_) => Decoded::Unavailable(EvidenceGapReason::NativeRepresentationRequired),
    })
}

fn resources(source: &CollectionDescription, values: &Map<String, Value>) -> Result<TelemetryRecord> {
    let at = canonical_time(text(values, "SampleAt")?).map_err(|_| locate_error!(invalid()))?;
    let replica_id = match values.get("ReplicaId") {
        Some(Value::Null) => None,
        Some(Value::String(id)) => Some(id.clone()),
        _ => return Err(locate_error!(invalid())),
    };
    let replica_role =
        serde_json::from_value(values.get("ReplicaRole").ok_or_else(|| locate_error!(invalid()))?.clone())
            .map_err(|_| locate_error!(invalid()))?;
    let metric_values = values.get("Metrics").ok_or_else(|| locate_error!(invalid()))?;
    let metrics: Vec<ResourceMetricSample> =
        serde_json::from_value(metric_values.clone()).map_err(|_| locate_error!(invalid()))?;
    let data_io_accounting =
        serde_json::from_value(values.get("DataIoAccounting").ok_or_else(|| locate_error!(invalid()))?.clone())
            .map_err(|_| locate_error!(invalid()))?;
    let projected = ResourceMeasurement { data_io_accounting, at, replica_id, replica_role, metrics };
    let native = values.get("NativeSample").ok_or_else(|| locate_error!(invalid()))?;
    if native.is_null() {
        return Ok(TelemetryRecord::from(projected));
    }
    let row: ResourceSampleRecord = serde_json::from_value(native.clone()).map_err(|_| locate_error!(invalid()))?;
    if !matches!(row, ResourceSampleRecord::ManagedInstance(_)) || !row.is_valid() {
        return Err(locate_error!(invalid()));
    }
    let expected = row.analytical_measurement();
    let scope = source.target.measurement_scope();
    let subject_claims_match = metric_values.as_array().is_some_and(|metrics| {
        metrics.iter().zip(&expected.metrics).all(|(value, metric)| {
            value.get("describes_subject").and_then(Value::as_bool) == Some(metric.describes_subject(scope))
        })
    });
    if expected.as_ref() != &projected || !subject_claims_match {
        return Err(locate_error!(invalid(), "evidence.resource_sample.projection_matches_original"));
    }
    Ok(TelemetryRecord::ResourceSample(row))
}

fn wait_counter(values: &Map<String, Value>) -> Result<TelemetryRecord> {
    let mechanism =
        serde_json::from_value(values.get("WaitMechanism").ok_or_else(|| locate_error!(invalid()))?.clone())
            .map_err(|_| locate_error!(invalid()))?;
    let scope = serde_json::from_value(values.get("MeasurementScope").ok_or_else(|| locate_error!(invalid()))?.clone())
        .map_err(|_| locate_error!(invalid()))?;
    let mut reset = json!({"kind":text(values,"ResetKind")?});
    if let Some(value) = optional_text(values, "ResetValue")? {
        reset["value"] = json!(value);
    }
    let reset = serde_json::from_value(reset).map_err(|_| locate_error!(invalid()))?;
    Ok(TelemetryRecord::WaitCounter(WaitCounterObservation {
        mechanism,
        source: text(values, "NativeSource")?.into(),
        wait_type: text(values, "WaitType")?.into(),
        scope,
        reset,
        waiting_tasks_count: text(values, "WaitingTasks")?.into(),
        wait_time_ms: text(values, "WaitTimeMs")?.into(),
        signal_wait_time_ms: text(values, "SignalWaitTimeMs")?.into(),
        max_wait_time_ms: text(values, "MaxWaitTimeMs")?.into(),
    }))
}

fn activity(values: &Map<String, Value>, references: &payloads::References<'_>) -> Result<Decoded<TelemetryRecord>> {
    let mut facts =
        values.get("ActivityFacts").and_then(Value::as_object).cloned().ok_or_else(|| locate_error!(invalid()))?;
    let statement = match payloads::definition(references, "/record/data/statement")? {
        Decoded::Record(statement) => statement,
        Decoded::Unavailable(reason) => return Ok(Decoded::Unavailable(reason)),
    };
    let original = references.get("/record/data/statement").ok_or_else(|| locate_error!(invalid()))?;
    if facts.get("statement") != Some(*original) {
        return Err(locate_error!(invalid()));
    }
    facts.insert("statement".into(), serde_json::to_value(statement).map_err(|_| locate_error!(invalid()))?);
    let row: ActivityObservation =
        serde_json::from_value(Value::Object(facts)).map_err(|_| locate_error!(invalid()))?;
    Ok(Decoded::Record(Box::new(TelemetryRecord::from(row))))
}

fn text<'a>(values: &'a Map<String, Value>, key: &str) -> Result<&'a str> {
    values.get(key).and_then(Value::as_str).ok_or_else(|| locate_error!(invalid()))
}
fn optional_text<'a>(values: &'a Map<String, Value>, key: &str) -> Result<Option<&'a str>> {
    match values.get(key) {
        Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text)),
        _ => Err(locate_error!(invalid())),
    }
}
fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

fn setting(values: &Map<String, Value>) -> Result<TelemetryRecord> {
    serde_json::from_value(json!({"stream":TelemetryStream::SettingObservations,"data":{
        "source":text(values,"NativeSource")?,"namespace":text(values,"SettingNamespace")?,"name":text(values,"SettingName")?,
        "scope":text(values,"MeasurementScope")?,"nature":text(values,"SettingNature")?,
        "value":optional_text(values,"ConfiguredValue")?,"value_in_use":optional_text(values,"ActiveValue")?,
        "value_for_secondary":optional_text(values,"SecondaryValue")?,"unit":optional_text(values,"NativeUnit")?,
        "native_context":optional_text(values,"NativeContext")?,"native_source":optional_text(values,"NativeValueSource")?,
        "pending_restart":values.get("PendingRestart").ok_or_else(|| locate_error!(invalid()))?,
        "native_is_default":values.get("NativeIsDefault").ok_or_else(|| locate_error!(invalid()))?,
        "default_value":optional_text(values,"DefaultValue")?,"default_source":text(values,"DefaultSource")?
    }})).map_err(|_|locate_error!(invalid()))
}
