//! Restore only the public details of an inline fact. The native owner resolves any
//! source-bound references before the native record and its receipt are validated.
use super::{Deadlock, NativeFact, ObjectVersion, Operational, ReadCell};
use crate::analytical::payloads::{PayloadInventory, whole_text};
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::{DeadlockEvent, DecodedProjection as Decoded, EvidenceGapReason, TelemetryStream};
use serde_json::{Value, json};

enum FactColumns<'row> {
    Observation(Operational<ReadCell<'row>>),
    Native(NativeFact<ReadCell<'row>>, Option<ObjectVersion<ReadCell<'row>>>),
    OwnState(NativeFact<ReadCell<'row>>),
}

impl<'row> FactColumns<'row> {
    fn read(stream: TelemetryStream, values: &'row serde_json::Map<String, Value>) -> Result<Self> {
        Ok(match stream {
            TelemetryStream::OperationalSamples => FactColumns::Observation(Operational::read(values)),
            TelemetryStream::ObjectDefinitions => {
                FactColumns::Native(NativeFact::read(values), Some(ObjectVersion::read(values)))
            }
            TelemetryStream::ReplicationSamples => FactColumns::Native(NativeFact::read(values), None),
            TelemetryStream::TuningObservations => FactColumns::OwnState(NativeFact::read(values)),
            _ => return Err(locate_error!(DeliveryProblem::UnsupportedSchema.error())),
        })
    }

    fn detail_prefix(&self, engine: bool) -> &'static str {
        match (self, engine) {
            (FactColumns::Observation(_), true) => "/record/data/body/data/fact/data",
            (FactColumns::Observation(_), false) => "/record/data/body/data",
            (FactColumns::Native(..), true) => "/record/data/fact/data/fact/data",
            (FactColumns::Native(..), false) => "/record/data/fact/data",
            (FactColumns::OwnState(_), _) => "/record/data/fact/fact/data",
        }
    }
}

impl PayloadInventory<'_> {
    pub fn fact_data(
        &self,
        stream: TelemetryStream,
        restore_observation: impl FnOnce(&str, &mut Value) -> Result<()>,
    ) -> Result<Decoded<Value>> {
        let fields = FactColumns::read(stream, self.values())?;
        let (state, kind, details) = match &fields {
            FactColumns::Observation(row) => (row.detail_state, row.fact_kind, row.details),
            FactColumns::Native(row, _) | FactColumns::OwnState(row) => (row.detail_state, row.fact_kind, row.details),
        };
        if state.text()? != "inline" {
            return Ok(Decoded::Unavailable(EvidenceGapReason::DetailInRecovery));
        }
        let kind = kind.text()?;
        let engine_kind = kind.split_once(':');
        let prefix = fields.detail_prefix(engine_kind.is_some());
        let mut details = match self.restore_details(details.value()?, prefix)? {
            Decoded::Record(details) => *details,
            Decoded::Unavailable(reason) => return Ok(Decoded::Unavailable(reason)),
        };
        if matches!(fields, FactColumns::Observation(_)) {
            restore_observation(kind, &mut details)?;
        }
        let data = match fields {
            FactColumns::OwnState(row) => {
                let Some((engine, kind)) = engine_kind else { return Err(locate_error!(invalid())) };
                row.native_data(json!({"engine":engine,"fact":{"kind":kind,"data":details}}), None)?
            }
            FactColumns::Observation(_) | FactColumns::Native(..) => {
                let tagged = match engine_kind {
                    Some((engine, kind)) => json!({
                        "kind":"engine","data":{"engine":engine,"fact":{"kind":kind,"data":details}}
                    }),
                    None => json!({"kind":kind,"data":details}),
                };
                match fields {
                    FactColumns::Observation(row) => row.observation(tagged)?,
                    FactColumns::Native(row, version) => row.native_data(tagged, version)?,
                    FactColumns::OwnState(_) => unreachable!(),
                }
            }
        };
        Ok(Decoded::Record(Box::new(data)))
    }
}

impl NativeFact<ReadCell<'_>> {
    fn native_data(&self, tagged: Value, version: Option<ObjectVersion<ReadCell<'_>>>) -> Result<Value> {
        let mut data = json!({"source":self.native_source.text()?,"fact":tagged});
        if let Some(version) = version {
            data["key"] = json!(self.fact_key.text()?);
            data["version"] = json!(version.definition_version.text()?);
        }
        Ok(data)
    }
}

impl Operational<ReadCell<'_>> {
    fn observation(&self, tagged: Value) -> Result<Value> {
        let mut data = json!({
            "source": self.native_source.text()?,
            "scope": self.measurement_scope.text()?,
            "body": tagged,
        });
        let key = self.fact_key.text()?;
        if !key.is_empty() {
            data["key"] = json!(key);
        }
        match self.observation_envelope.supplied() {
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
        Ok(data)
    }
}

impl Deadlock {
    /// The event as the server recorded it. Only a graph that had no room in its row is whole only in the recovery store.
    pub fn decode(values: &serde_json::Map<String, Value>) -> Result<Decoded<DeadlockEvent>> {
        let row = Self::read(values);
        if row.detail_state.text()? != "inline" {
            return Ok(Decoded::Unavailable(EvidenceGapReason::DetailInRecovery));
        }
        let mut details = row.details.value()?.clone();
        let processes = details.get_mut("processes").and_then(Value::as_array_mut);
        for process in processes.ok_or_else(|| locate_error!(invalid()))? {
            let statement = process.get_mut("statement").ok_or_else(|| locate_error!(invalid()))?;
            if !statement.is_null() {
                *statement = match whole_text(statement)? {
                    Some(text) => json!(text),
                    None => return Ok(Decoded::Unavailable(EvidenceGapReason::DetailInRecovery)),
                };
            }
        }
        let event = json!({
            "position": row.event_position.text()?,
            "file_id": row.file_id.text()?,
            "file_offset": row.file_offset.text()?,
            "graph_ordinal": row.graph_ordinal.value()?,
            "at": row.event_at.text()?,
            "processes": details["processes"].take(),
            "resources": details["resources"].take(),
            "pattern": row.pattern.text()?,
        });
        serde_json::from_value(event)
            .map(|event| Decoded::Record(Box::new(event)))
            .map_err(|_| locate_error!(invalid()))
    }
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests;
