use crate::telemetry::*;
use culprit_check_kit::replication::{ReplicationEntry, ReplicationReference};
use culprit_model::i18n::ReportText;
use culprit_model::{MeasurementScope, t};

pub(crate) fn entry(
    row: &ReplicationObservation,
    scope: MeasurementScope,
    title: String,
    explanation: ReportText,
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
