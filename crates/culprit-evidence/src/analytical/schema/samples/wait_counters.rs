//! Counter reset markers keep their native kind and original value in separate columns.
use super::{WaitCounter, cell};
use culprit_model::{ResetMarker, Result, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::wait_semantics::WaitCounterObservation;
use serde_json::{Map, Value, json};

impl WaitCounter {
    pub fn from_observation(row: &WaitCounterObservation) -> Result<Self> {
        let (kind, value) = match &row.reset {
            ResetMarker::At(utc) => ("at", Some(utc)),
            ResetMarker::Generation(generation) => ("generation", Some(generation)),
            ResetMarker::Unknown => ("unknown", None),
        };
        Ok(Self {
            native_source: cell(&row.source)?,
            wait_type: cell(&row.wait_type)?,
            wait_mechanism: cell(&row.mechanism)?,
            measurement_scope: cell(&row.scope)?,
            reset_kind: cell(kind)?,
            reset_value: cell(&value)?,
            waiting_tasks: cell(&row.waiting_tasks_count)?,
            wait_time_ms: cell(&row.wait_time_ms)?,
            signal_wait_time_ms: cell(&row.signal_wait_time_ms)?,
            max_wait_time_ms: cell(&row.max_wait_time_ms)?,
        })
    }

    pub fn decode(values: &Map<String, Value>) -> Result<WaitCounterObservation> {
        let row = Self::read(values);
        let mechanism = row.wait_mechanism.decode()?;
        let scope = row.measurement_scope.decode()?;
        let mut reset = json!({"kind":row.reset_kind.text()?});
        if let Some(value) = row.reset_value.optional_text()? {
            reset["value"] = json!(value);
        }
        let reset = serde_json::from_value(reset).map_err(|_| locate_error!(DeliveryProblem::Integrity.error()))?;
        Ok(WaitCounterObservation {
            mechanism,
            source: row.native_source.text()?.into(),
            wait_type: row.wait_type.text()?.into(),
            scope,
            reset,
            waiting_tasks_count: row.waiting_tasks.decode()?,
            wait_time_ms: row.wait_time_ms.decode()?,
            signal_wait_time_ms: row.signal_wait_time_ms.decode()?,
            max_wait_time_ms: row.max_wait_time_ms.decode()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{ResetMarker, WaitCounter, WaitCounterObservation};
    use crate::analytical::schema::ProjectedRow;
    use culprit_model::MeasurementScope;

    #[test]
    fn reset_marker_round_trip_distinguishes_unknown_from_a_missing_value() {
        for reset in [
            ResetMarker::At("2026-01-01T00:00:00Z".into()),
            ResetMarker::Generation("second".into()),
            ResetMarker::Unknown,
        ] {
            let original = WaitCounterObservation {
                mechanism: None,
                source: "counter-source".into(),
                wait_type: "lock".into(),
                scope: MeasurementScope::Database,
                reset,
                waiting_tasks_count: culprit_model::Counter::new(123),
                wait_time_ms: culprit_model::Counter::new(9_007_199_254_740_993),
                signal_wait_time_ms: culprit_model::Counter::new(1),
                max_wait_time_ms: culprit_model::Counter::new(9_007_199_254_740_992),
            };
            let mut row = ProjectedRow::default();
            WaitCounter::from_observation(&original).unwrap().append_to(&mut row).unwrap();
            let mut values = serde_json::to_value(row).unwrap();
            let fields = values.as_object_mut().unwrap();
            assert_eq!(WaitCounter::decode(fields).unwrap(), original);
            fields.remove("ResetValue");
            assert!(WaitCounter::decode(fields).is_err());
        }
    }
}
