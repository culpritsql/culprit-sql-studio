//! Last-failure timestamps are native event evidence. A counter value on its own cannot date a failure.
use super::*;

impl ProviderIncident {
    pub(super) fn postgres_event(
        family: ProviderIncidentSource,
        header: &CollectionDescription,
        row: &OperationalObservation,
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
            && !matches!(&count.reset,crate::ResetMarker::At(reset) if ObservationBounds::new(reset,&at).is_none())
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
