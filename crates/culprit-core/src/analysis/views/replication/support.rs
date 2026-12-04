use crate::{ReplicationEntry, ReplicationField, ReplicationReference, telemetry::*};
use culprit_model::{MeasurementScope, format, t};

pub(crate) fn entry(
    row: &ReplicationObservation,
    scope: MeasurementScope,
    title: String,
    explanation: String,
) -> ReplicationEntry {
    ReplicationEntry {
        reference: ReplicationReference { source: row.source.clone(), observation_key: row.fact.key() },
        scope,
        conditions: vec![],
        title,
        explanation,
        fields: vec![],
        groups: vec![],
        session: None,
        unresolved_session_id: None,
        investigation: t!("view.replication.investigate"),
        verify: t!("view.replication.verify"),
    }
}

pub(crate) use culprit_check_kit::replication::native;

/// Exact integer and decimal measurements are formatted directly from native text, without an f64 round trip.
pub(crate) fn number(key: &str, label: String, value: Option<&str>) -> ReplicationField {
    ReplicationField { key: key.into(), label, value: value.map(|value| format::digits(value.into())) }
}
