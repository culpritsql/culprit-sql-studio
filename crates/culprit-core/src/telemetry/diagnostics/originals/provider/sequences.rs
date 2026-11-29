//! An allocation boundary can be established from one native point without predicting an exhaustion date.
use super::*;
use crate::catalog_projection::{mysql_sequence_capacity, pg_sequence_capacity};

pub(super) fn boundary(
    family: ProviderIncidentSource,
    header: &CollectionDescription,
    row: &OperationalObservation,
    point: &NativeCatalogCounters,
) -> Option<ProviderIncident> {
    if !point.is_valid() || row.key != point.catalog.key().ok()? || point.counters.scope != MeasurementScope::Database {
        return None;
    }
    let identity = &point.catalog.identity;
    let properties = &point.catalog.properties;
    let (sequence, incident) = match (family, row.source.as_str(), point.catalog.object_type.as_str()) {
        (ProviderIncidentSource::PostgresSequences, "pg_sequences", "sequence") => {
            positive(&identity.id)?;
            positive(identity.qualifiers.get("database_oid")?)?;
            if !matches!(properties.get("cycle")?.as_str(), "f" | "false") {
                return None;
            }
            let sequence = pg_sequence_capacity(point)?;
            let incident = ProviderIncident::SequenceBoundary { sequence: sequence.name.clone() };
            (sequence, incident)
        }
        (ProviderIncidentSource::MysqlAllocators, "information_schema.tables", "auto-increment") => {
            let name = properties.get("name")?;
            if identity.qualifiers.get("schema")? != &header.target.database()?.database
                || identity.id != serde_json::to_string(&[name]).ok()?
            {
                return None;
            }
            let counter = point.counters.counters.iter().find(|value| {
                value.key == "next_value"
                    && value.native_name == "next_value"
                    && value.native_object == row.source
                    && value.scope == point.counters.scope
                    && value.nature == CounterNature::Gauge
                    && value.unit == CounterUnit::Count
            })?;
            let step = positive(properties.get("step")?)?;
            let sequence = mysql_sequence_capacity(
                name.clone(),
                properties.get("table_name").cloned(),
                properties.get("column_type")?,
                counter.value.integer()?.to_string(),
                step.to_string(),
            )?;
            (sequence, ProviderIncident::AutoIncrementBoundary { column: name.clone() })
        }
        _ => return None,
    };
    let (remaining, span) = sequence.remaining()?;
    (remaining == 0 && span > 0).then_some(incident)
}

#[cfg(test)]
mod tests;
