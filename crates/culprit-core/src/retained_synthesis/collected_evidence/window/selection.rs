//! Native scope and available definition bindings for retained windows.
use super::{OriginalProjection, Result, validation};
use crate::evidence::NativeProjection;
use crate::telemetry::{ExportedRecord, TelemetryRecord};
use culprit_evidence::original_projection::window::{NativeInterval, sections::DefinitionKey};
use culprit_protocol::SourcePartition;

pub(super) fn qualified(original: &dyn OriginalProjection<NativeProjection>) -> bool {
    original.source().is_partition_qualified()
        && (original.source().target.database().is_some_and(|database| database.incarnation.is_some())
            || matches!(
                &original.source().partition,
                SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) }
            ))
}
pub(super) fn native_interval(original: &dyn OriginalProjection<NativeProjection>) -> Result<Option<NativeInterval>> {
    if original.source().query_history().is_none() {
        return Ok(None);
    }
    validation::capture(original)?;
    Ok(Some(NativeInterval { captured: original.source().captured_range()?, qualified: qualified(original) }))
}

pub(super) fn available_definition(row: &ExportedRecord) -> Option<(DefinitionKey<'_>, &TelemetryRecord)> {
    let key = match &row.record {
        TelemetryRecord::QueryDefinition(query) if query.sql.is_available() => DefinitionKey::Query(&query.id),
        TelemetryRecord::PlanDefinition(plan) if plan.plan.is_available() => DefinitionKey::Plan(&plan.id),
        _ => return None,
    };
    Some((key, &row.record))
}
