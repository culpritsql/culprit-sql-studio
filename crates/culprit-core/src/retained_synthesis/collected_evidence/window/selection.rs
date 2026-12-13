//! Native scope and available definition bindings for retained windows.
use super::{OriginalProjection, Result, validation};
use crate::evidence::NativeProjection;
use crate::telemetry::{ExportedRecord, TelemetryRecord};
use culprit_evidence::original_projection::window::{NativeInterval, sections::DefinitionKey};
pub(super) fn native_interval(original: &dyn OriginalProjection<NativeProjection>) -> Result<Option<NativeInterval>> {
    if original.source().query_history().is_none() {
        return Ok(None);
    }
    validation::capture(original)?;
    Ok(Some(NativeInterval {
        captured: original.source().captured_range()?,
        qualified: super::history::source(original.source())?.qualified(),
    }))
}

pub(super) fn available_definition(row: &ExportedRecord) -> Option<(DefinitionKey<'_>, &TelemetryRecord)> {
    let key = match &row.record {
        TelemetryRecord::QueryDefinition(query) if query.sql.is_available() => DefinitionKey::Query(&query.id),
        TelemetryRecord::PlanDefinition(plan) if plan.plan.is_available() => DefinitionKey::Plan(&plan.id),
        _ => return None,
    };
    Some((key, &row.record))
}
