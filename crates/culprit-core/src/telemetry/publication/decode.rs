//! Reconstruction rules for authenticated analytical projections.

use crate::telemetry::*;
use culprit_model::time::canonical_time;
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::{DecodedProjection as Decoded, EvidenceGapReason, TelemetryStream};
use serde_json::{Map, Value, json};

use culprit_evidence::analytical::{
    payloads::PayloadInventory,
    schema::{
        control::Connection,
        derived::Diagnosis,
        facts::NativeFact,
        queries::{Runtime, Waits},
        samples::{Resource, Setting, WaitCounter},
    },
};
mod queries;

pub fn decode_record(
    source: &CollectionDescription,
    stream: TelemetryStream,
    values: &Map<String, Value>,
) -> Result<Decoded<TelemetryRecord>> {
    let payloads = PayloadInventory::from_row(values)?;
    let native = match stream {
        TelemetryStream::ResourceSamples => Decoded::Record(Box::new(resources(source, values)?)),
        TelemetryStream::WaitCounterSamples => {
            Decoded::Record(Box::new(TelemetryRecord::WaitCounter(WaitCounter::decode(values)?)))
        }
        TelemetryStream::SettingObservations => Decoded::Record(Box::new(setting(values)?)),
        TelemetryStream::ActivityObservations => activity(&payloads)?,
        TelemetryStream::OperationalSamples
        | TelemetryStream::ObjectDefinitions
        | TelemetryStream::ReplicationSamples
        | TelemetryStream::TuningObservations => {
            let data = match payloads.fact_data(stream, |kind, details| restore_observation(source, kind, details))? {
                Decoded::Record(data) => *data,
                Decoded::Unavailable(reason) => return Ok(Decoded::Unavailable(reason)),
            };
            fact_record(stream, values, data)?
        }
        TelemetryStream::DerivedIncidents | TelemetryStream::DerivedFindings | TelemetryStream::DerivedChanges => {
            let data = Diagnosis::read(values).retained_details()?;
            let record =
                serde_json::from_value(json!({"stream":stream,"data":data})).map_err(|_| locate_error!(invalid()))?;
            if let TelemetryRecord::DerivedFinding(row) = &record {
                row.require_advice_owner(&source.target.engine()).map_err(|_| locate_error!(invalid()))?;
            }
            Decoded::Record(Box::new(record))
        }
        TelemetryStream::CollectorConnections => {
            let connection = Connection::read(values).details.decode()?;
            Decoded::Record(Box::new(TelemetryRecord::CollectorConnection(connection)))
        }
        TelemetryStream::QueryRuntime => Runtime::decode(values)?.map(TelemetryRecord::QueryRuntime),
        TelemetryStream::QueryWaits => Waits::decode(values)?.map(TelemetryRecord::QueryWaits),
        TelemetryStream::QueryDefinitions => queries::query(values, &payloads)?,
        TelemetryStream::PlanDefinitions => queries::plan(values, &payloads)?,
        _ => return Err(locate_error!(DeliveryProblem::UnsupportedSchema.error())),
    };
    let record = match native {
        Decoded::Record(record) => *record,
        Decoded::Unavailable(reason) => return Ok(Decoded::Unavailable(reason)),
    };
    payloads.validate(record.definition_payloads())?;
    Ok(Decoded::Record(Box::new(record)))
}

fn restore_observation(source: &CollectionDescription, kind: &str, details: &mut Value) -> Result<()> {
    if kind == "diagnostic-revision" {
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
    if culprit_mssql::publication_references::is_page_wait(kind) {
        source.restore_page_target_reference(details)?;
    }
    if kind == "counter-set" {
        source.restore_database_counter_reference(details)?;
    }
    Ok(())
}

fn fact_record(stream: TelemetryStream, values: &Map<String, Value>, data: Value) -> Result<Decoded<TelemetryRecord>> {
    Ok(match serde_json::from_value(json!({"stream": stream, "data": data})) {
        Ok(record) => {
            let fact_key = match &record {
                TelemetryRecord::Tuning(observation) => Some(observation.fact.key()),
                TelemetryRecord::Replication(observation) => Some(observation.fact.key()),
                _ => None,
            };
            if let Some(key) = fact_key
                && key != NativeFact::read(values).fact_key.text()?
            {
                return Err(locate_error!(invalid()));
            }
            Decoded::Record(Box::new(record))
        }
        Err(_) => Decoded::Unavailable(EvidenceGapReason::NativeRepresentationRequired),
    })
}

fn resources(source: &CollectionDescription, values: &Map<String, Value>) -> Result<TelemetryRecord> {
    let fields = Resource::read(values);
    let at = canonical_time(fields.sample_at.text()?).map_err(|_| locate_error!(invalid()))?;
    let projected = ResourceMeasurement {
        at,
        replica_id: fields.replica_id.optional_text()?.map(str::to_owned),
        replica_role: fields.replica_role.decode()?,
        metrics: fields.verified_metrics(source.target.measurement_scope())?,
        data_io_accounting: fields.data_io_accounting.decode()?,
    };
    let Some(row) = fields.native_sample.decode::<Option<ResourceSampleRecord>>()? else {
        return Ok(TelemetryRecord::from(projected));
    };
    if !matches!(row, ResourceSampleRecord::ManagedInstance(_)) || !row.is_valid() {
        return Err(locate_error!(invalid()));
    }
    if row.analytical_measurement().as_ref() != &projected {
        return Err(locate_error!(invalid(), "evidence.resource_sample.projection_matches_original"));
    }
    Ok(TelemetryRecord::ResourceSample(row))
}

fn activity(references: &PayloadInventory<'_>) -> Result<Decoded<TelemetryRecord>> {
    let facts = match references.activity_facts()? {
        Decoded::Record(facts) => *facts,
        Decoded::Unavailable(reason) => return Ok(Decoded::Unavailable(reason)),
    };
    let row: ActivityObservation = serde_json::from_value(facts).map_err(|_| locate_error!(invalid()))?;
    Ok(Decoded::Record(Box::new(TelemetryRecord::from(row))))
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

fn setting(values: &Map<String, Value>) -> Result<TelemetryRecord> {
    let row = Setting::read(values);
    Ok(TelemetryRecord::Setting(SettingObservation {
        source: row.native_source.text()?.into(),
        namespace: row.setting_namespace.text()?.into(),
        name: row.setting_name.text()?.into(),
        scope: row.measurement_scope.decode_text()?,
        nature: row.setting_nature.decode_text()?,
        value: row.configured_value.optional_text()?.map(str::to_owned),
        value_in_use: row.active_value.optional_text()?.map(str::to_owned),
        value_for_secondary: row.secondary_value.optional_text()?.map(str::to_owned),
        unit: row.native_unit.optional_text()?.map(str::to_owned),
        native_context: row.native_context.optional_text()?.map(str::to_owned),
        native_source: row.native_value_source.optional_text()?.map(str::to_owned),
        pending_restart: row.pending_restart.decode()?,
        native_is_default: row.native_is_default.decode()?,
        default_value: row.default_value.optional_text()?.map(str::to_owned),
        default_source: row.default_source.decode_text()?,
    }))
}
