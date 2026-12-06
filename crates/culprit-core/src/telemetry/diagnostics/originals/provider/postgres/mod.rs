//! PostgreSQL and TimescaleDB provider incident classification and recovery checks.
use super::*;

mod cleanup;
pub use cleanup::PostgresCleanupPin;
pub(in crate::telemetry) use cleanup::PostgresCleanupRoster;

pub(super) const ENGINE: EngineId = crate::engine_ids::POSTGRES;

pub(super) fn from_operational_record(
    family: ProviderIncidentSource,
    header: &CollectionDescription,
    row: &crate::Observation,
) -> Option<ProviderIncident> {
    match (family, &row.body) {
        (ProviderIncidentSource::PostgresSequences, crate::ObservationBody::CatalogCounters(point))
            if row.source == "pg_sequences" && point.catalog.object_type == "sequence" =>
        {
            allocation_capacity(row, point)
        }
        (
            ProviderIncidentSource::PostgresDatabase | ProviderIncidentSource::PostgresArchiver,
            crate::ObservationBody::CounterSet(point),
        ) => ProviderIncident::postgres_event(family, header, row, point),
        _ => None,
    }
}

fn allocation_capacity(row: &crate::Observation, point: &NativeCatalogCounters) -> Option<ProviderIncident> {
    let identity = &point.catalog.identity;
    positive(&identity.id)?;
    positive(identity.qualifiers.get("database_oid")?)?;
    if !matches!(point.catalog.properties.get("cycle")?.as_str(), "f" | "false") {
        return None;
    }
    let sequence = culprit_postgres_knowledge::catalog_scan::project_sequence(&point.catalog.properties)?;
    let steps = super::sequences::capacity_steps(row, point, &sequence)?;
    Some(ProviderIncident::SequenceBoundary {
        sequence: sequence.name,
        remaining_steps: std::num::NonZeroU16::new(steps),
    })
}

impl ProviderIncident {
    /// Last-failure timestamps are native event evidence. A counter value on its own cannot date a failure.
    pub(super) fn postgres_event(
        family: ProviderIncidentSource,
        header: &CollectionDescription,
        row: &crate::Observation,
        point: &NativeCounterSet,
    ) -> Option<Self> {
        if point.identity.id != row.source || point.key().ok()? != row.key {
            return None;
        }
        let (counter, time_field) = match (family, row.source.as_str()) {
            (ProviderIncidentSource::PostgresDatabase, "pg_stat_database")
                if point.scope == MeasurementScope::Database =>
            {
                let database = header.target.database()?;
                if point.properties.get("datname")? != &database.database
                    || positive(point.identity.qualifiers.get("dbid")?).is_none()
                {
                    return None;
                }
                ("checksum_failures", "checksum_last_failure")
            }
            (ProviderIncidentSource::PostgresArchiver, "pg_stat_archiver")
                if point.scope == MeasurementScope::Server =>
            {
                ("failed_count", "last_failed_time")
            }
            _ => return None,
        };
        let count = point.counters.iter().find(|c| {
            c.key == counter
                && c.native_name == counter
                && c.native_object == row.source
                && c.scope == point.scope
                && c.unit == CounterUnit::Count
                && c.nature == CounterNature::Cumulative
        })?;
        if count.value.integer()? == 0 {
            return None;
        }
        let at = canonical_time(point.properties.get(time_field)?).ok()?;
        let boot = point.identity.qualifiers.get("postmaster_started_at")?;
        if ObservationBounds::new(boot, &header.observation.snapshot()?.observed_until)?.contains(&at)
            && !matches!(&count.reset, crate::ResetMarker::At(reset) if ObservationBounds::new(reset, &at).is_none())
        {
            match family {
                ProviderIncidentSource::PostgresDatabase => Some(Self::ChecksumFailure { at }),
                ProviderIncidentSource::PostgresArchiver => {
                    Some(Self::ArchiveFailure { at, wal: point.properties.get("last_failed_wal")?.clone() })
                }
                _ => None,
            }
        } else {
            None
        }
    }
}
