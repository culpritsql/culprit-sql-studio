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
        (
            ProviderIncidentSource::TimescaleJobs,
            crate::ObservationBody::EngineId(crate::facts::EngineFact::Postgres(
                crate::facts::PostgresFact::TimescaleContinuousAggregate(_),
            )),
        ) => {
            let point = TimescaleContinuousAggregate::from_freshness_record(header, row)?;
            if !point.behind_objective()? {
                return None;
            }
            Some(ProviderIncident::TimescaleMaterializationLate {
                view: point.view.clone(),
                max_lag_minutes: point.objective()?.max_lag_minutes,
            })
        }
        (
            ProviderIncidentSource::TimescaleJobs,
            crate::ObservationBody::EngineId(crate::facts::EngineFact::Postgres(
                crate::facts::PostgresFact::TimescaleJobRun(run),
            )),
        ) => {
            let SourceObservation::Snapshot {
                snapshot,
                header: None,
                scope:
                    Some(crate::facts::EngineFact::Postgres(crate::facts::PostgresFact::TimescaleJobsScope { metadata })),
            } = &header.observation
            else {
                return None;
            };
            if !metadata.accepts(snapshot, row)
                || row.key != run.key().ok()?
                || run.succeeded != Some(false)
                || ObservationBounds::new(run.finished_at.as_deref()?, &run.observed_at).is_none()
            {
                return None;
            }
            Some(ProviderIncident::TimescaleJobFailed {
                job: run.job_id.clone(),
                started_at: run.started_at.clone(),
                finished_at: run.finished_at.clone()?,
                sql_state: run.sql_state.clone(),
                native_run_id: run.native_run_id.clone(),
                extension: metadata.extension.as_ref()?.key().ok()?,
            })
        }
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
    let sequence = crate::catalog_projection::pg_sequence_capacity(point)?;
    let steps = super::sequences::capacity_steps(row, point, &sequence)?;
    Some(ProviderIncident::SequenceBoundary {
        sequence: sequence.name,
        remaining_steps: std::num::NonZeroU16::new(steps),
    })
}

pub(super) fn sequence_capacity_title(name: &str, remaining_steps: Option<std::num::NonZeroU16>) -> String {
    match remaining_steps {
        None => crate::t!("incident.native.sequence.boundary", name = name),
        Some(steps) => crate::t!(
            "incident.native.sequence.near_boundary",
            name = name,
            n = steps.get(),
            count = crate::format::digits(steps.to_string())
        ),
    }
}

pub(super) fn observes_healthy_operational(
    family: ProviderIncidentSource,
    header: &CollectionDescription,
    row: &crate::Observation,
) -> bool {
    matches!(
        (family, &row.body),
        (
            ProviderIncidentSource::TimescaleJobs,
            crate::ObservationBody::EngineId(crate::facts::EngineFact::Postgres(
                crate::facts::PostgresFact::TimescaleContinuousAggregate(_)
            ))
        ) if TimescaleContinuousAggregate::from_freshness_record(header, row)
            .and_then(|point| point.behind_objective())
            == Some(false)
    )
}

pub(super) fn classify_engine_snapshot(source: &CollectionDescription) -> Option<ProviderIncidentSource> {
    match &source.observation {
        SourceObservation::Snapshot {
            snapshot,
            header: None,
            scope: Some(crate::facts::EngineFact::Postgres(crate::facts::PostgresFact::TimescaleJobsScope { metadata })),
        } if metadata.matches_source(source, snapshot) => Some(ProviderIncidentSource::TimescaleJobs),
        _ => None,
    }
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
