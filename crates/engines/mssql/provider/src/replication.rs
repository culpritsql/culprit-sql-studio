//! One bounded native reader serves interactive replication advice and telemetry export.
use crate::pressure::PressureReading;
use crate::{
    read::{NativeRead, ReadError, integer, invalid_data, optional_integer, optional_text, text},
    value::Rec,
};
use culprit_core::{
    Coverage, Replica, Result, Setting,
    telemetry::{AvailabilityReplicaSample, CollectionStop, GeoReplicationSample, ReplicationFact, canonical_time},
};
use std::collections::BTreeSet;
pub(crate) mod authority;
pub(crate) mod azure_state;
mod fields;
pub(crate) mod hyperscale;
mod native;
mod selection;
use fields::{availability_replica, geo_link};
pub(crate) use selection::read_selected;

pub(crate) use culprit_mssql_knowledge::replication::{AvailabilityColumns, MAX_REPLICAS, availability_sql};
use culprit_mssql_knowledge::replication::{GEO, LAYOUT, availability_sql_for_scope};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Selection {
    AvailabilityGroup,
    GeoLinks,
    Hyperscale,
    AzureLocalState,
}

async fn read<R: NativeRead>(
    reader: &mut R,
    edition: i64,
    selection: Selection,
    limit: usize,
) -> Result<selection::Part> {
    read_for_scope(reader, edition, selection, limit, false).await.map(|(part, _)| part)
}
async fn read_for_scope<R: NativeRead>(
    reader: &mut R,
    edition: i64,
    selection: Selection,
    limit: usize,
    local_only: bool,
) -> Result<(selection::Part, Option<String>)> {
    let limit = limit.min(MAX_REPLICAS);
    let (sql, decode): (String, fn(&Rec) -> Result<ReplicationFact>) = match selection {
        Selection::GeoLinks => (GEO.into(), geo_link),
        Selection::Hyperscale | Selection::AzureLocalState => return Err(invalid_data()), // Requires the independent held Context.
        Selection::AvailabilityGroup => {
            let layout = match native::read(reader, LAYOUT, 1).await? {
                native::NativeRows::Available(rows) => rows,
                native::NativeRows::Unavailable(error) => {
                    return Ok((selection::Part::Unavailable { selection, error }, None));
                }
            };
            let [layout] = layout.as_slice() else { return Err(invalid_data()) };
            // IsHadrEnabled is documented for boxed SQL Server, not Managed Instance. MI reads its
            // supported AG interface even when this property is NULL or zero.
            if matches!(edition, 2..=4) {
                match optional_integer(layout, "hadr_enabled")? {
                    Some(0) => return Ok((selection::Part::observed(selection, vec![]), None)),
                    Some(1) => {}
                    _ => return Err(CollectionStop::SourceUnavailable.error()),
                }
            }
            let columns = AvailabilityColumns {
                lag: layout_flag(layout, "lag_column")?,
                primary_role: layout_flag(layout, "primary_column")?,
                distributed: layout_flag(layout, "distributed_column")?,
                basic: layout_flag(layout, "basic_column")?,
                dtc: layout_flag(layout, "dtc_column")?,
                database_failover: layout_flag(layout, "database_failover_column")?,
                cluster: layout_flag(layout, "cluster_column")?,
                required_secondaries: layout_flag(layout, "required_secondaries_column")?,
                sequence: layout_flag(layout, "sequence_column")?,
                seeding: layout_flag(layout, "seeding_column")?,
                read_write_routing: layout_flag(layout, "read_write_routing_column")?,
            };
            (
                if local_only { availability_sql_for_scope(columns, true) } else { availability_sql(columns) },
                availability_replica,
            )
        }
    };
    let rows = match native::read(reader, &sql, limit + 1).await? {
        native::NativeRows::Available(rows) => rows,
        native::NativeRows::Unavailable(error) => return Ok((selection::Part::Unavailable { selection, error }, None)),
    };
    if rows.len() > limit {
        return Err(CollectionStop::RowLimit.error());
    }
    let at = if local_only {
        rows.first().map(|row| canonical_time(&text(row, "recovery_observed_at")?)).transpose()?
    } else {
        None
    };
    let mut keys = BTreeSet::new();
    let facts = rows
        .iter()
        .map(|row| {
            let fact = decode(row)?;
            if !fact.is_valid() || !keys.insert(fact.key()) {
                return Err(invalid_data());
            }
            Ok(fact)
        })
        .collect::<Result<Vec<_>>>()?;
    Ok((selection::Part::observed(selection, facts), at))
}

fn layout_flag(row: &Rec, name: &str) -> Result<bool> {
    match integer(row, name)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(invalid_data()),
    }
}

fn native_code(row: &Rec, name: &str) -> Result<Option<u8>> {
    optional_integer(row, name)?.map(|value| value.try_into().map_err(|_| invalid_data())).transpose()
}

fn counter(row: &Rec, name: &str) -> Result<Option<String>> {
    Ok(optional_integer(row, name)?.map(|value| value.to_string()))
}
pub(crate) fn application(fact: &ReplicationFact) -> Option<Replica> {
    use culprit_core::facts::{EngineFact, MssqlFact};
    match fact {
        ReplicationFact::Engine(EngineFact::Mssql(MssqlFact::AvailabilityGroup(row))) => row.scan_summary(),
        ReplicationFact::Engine(EngineFact::Mssql(MssqlFact::GeoLink(row))) => row.scan_summary(),
        _ => None,
    }
}

fn direction_known(fact: &ReplicationFact) -> bool {
    use culprit_core::facts::{EngineFact, MssqlFact};
    match fact {
        ReplicationFact::Engine(EngineFact::Mssql(MssqlFact::AvailabilityGroup(row))) => row.direction_observed(),
        ReplicationFact::Engine(EngineFact::Mssql(MssqlFact::GeoLink(row))) => row.direction_observed(),
        _ => false,
    }
}
fn record_application_result(coverage: &mut Coverage, result: Result<Vec<ReplicationFact>>) -> Vec<Replica> {
    let Some(rows) = coverage.read_rows(&crate::sources::REPLICATION, result) else { return vec![] };
    if rows.iter().any(|row| !direction_known(row)) {
        coverage.partial(
            &crate::sources::REPLICATION,
            culprit_model::message!("provider.mssql.replication.direction_unknown"),
        );
    }
    rows.iter().filter_map(application).collect()
}
fn record_local_role(settings: &mut Vec<culprit_core::Setting>, facts: &[ReplicationFact]) {
    use culprit_core::facts::{EngineFact, MssqlFact};
    let secondary = facts.iter().any(|fact| match fact {
        ReplicationFact::Engine(EngineFact::Mssql(MssqlFact::AvailabilityGroup(row))) => row.is_local_secondary(),
        ReplicationFact::Engine(EngineFact::Mssql(MssqlFact::GeoLink(row))) => row.is_local_secondary(),
        _ => false,
    });
    if secondary && !settings.iter().any(|value| value.name == culprit_core::REPLICA_SETTING) {
        settings.push(culprit_core::Setting {
            name: culprit_core::REPLICA_SETTING.into(),
            value: "readable-secondary".into(),
            default_value: None,
            scope: "database".into(),
        });
    }
}
pub(crate) async fn collect(
    pool: std::sync::Arc<crate::conn::Pool>,
    probe: &crate::probe::Probe,
    settings: &mut Vec<Setting>,
    pressure: &mut Option<PressureReading>,
) -> Coverage {
    let mut reader = crate::read::ReadSession::new(pool, culprit_protocol::CollectionBudget::default());
    collect_from(&mut reader, probe.engine_edition, &probe.grant_hint(), settings, pressure).await
}

async fn collect_from<R: NativeRead>(
    reader: &mut R,
    edition: i64,
    grant_hint: &str,
    settings: &mut Vec<Setting>,
    pressure: &mut Option<PressureReading>,
) -> Coverage {
    use culprit_core::telemetry::{ObservationReadContext, ReplicationSnapshot, SourceShutdown};
    let from = std::time::SystemTime::now();
    let result = read_selected(reader, edition, MAX_REPLICAS).await;
    let shutdown = reader.close().await;
    let until = std::time::SystemTime::now();
    let mut coverage = Coverage::default();
    if shutdown == SourceShutdown::Unconfirmed {
        match &result {
            Err(error) => coverage.source_failed(&crate::sources::REPLICATION, error),
            Ok(read) => {
                for part in &read.parts {
                    part.record_scan_failure(&mut coverage);
                }
            }
        }
        coverage.source_failed(&crate::sources::REPLICATION, &CollectionStop::CancellationUnconfirmed.error());
        return coverage;
    }
    let completed = result.and_then(|read| {
        let context = ObservationReadContext::collector(from, until)?;
        let (observations, sources) = read.into_scan_observations();
        let raw = ReplicationSnapshot { context: context.into(), sources, observations };
        if !raw.is_valid() {
            return Err(invalid_data());
        }
        Ok(raw)
    });
    match completed {
        Ok(raw) => {
            for source in &raw.sources {
                let rows = if source.state == culprit_model::SourceState::Unavailable {
                    let error = culprit_model::Error::new(
                        source.error_code.unwrap_or(culprit_model::ErrorCode::QueryFailed),
                        culprit_model::t!("provider.mssql.replication.native_unavailable"),
                    );
                    Err(if error.code == culprit_model::ErrorCode::PermissionDenied {
                        error.with_hint(grant_hint)
                    } else {
                        error
                    })
                } else {
                    Ok(raw
                        .observations
                        .iter()
                        .filter(|row| row.source == source.source)
                        .map(|row| row.fact.clone())
                        .collect::<Vec<_>>())
                };
                if let Ok(facts) = &rows {
                    record_local_role(settings, facts);
                }
                pressure
                    .get_or_insert_with(PressureReading::default)
                    .readings
                    .base
                    .replicas
                    .extend(record_application_result(&mut coverage, rows));
                if !source.complete_scope && source.state != culprit_model::SourceState::Unavailable {
                    coverage.partial(
                        &crate::sources::REPLICATION,
                        culprit_model::message!("provider.mssql.replication.visibility_partial"),
                    );
                }
            }
            pressure.get_or_insert_with(PressureReading::default).contexts.replication = Some(Box::new(raw));
        }
        Err(error) => coverage.source_failed(&crate::sources::REPLICATION, &error),
    }
    coverage
}

#[cfg(test)]
pub(crate) mod tests;

/// Same layout/projection/decoder; this selected route observes only the current local AG database row.
pub(crate) async fn local_secondary<R: NativeRead>(
    reader: &mut R,
    owner: &crate::local_source::Context,
) -> Result<(AvailabilityReplicaSample, String)> {
    if !culprit_mssql_knowledge::replication::permits_local_recovery(
        owner.activity.edition,
        owner.activity.major,
        owner.activity.writable,
    ) || !owner.is_qualified()
    {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    let (part, at) = read_for_scope(reader, owner.activity.edition, Selection::AvailabilityGroup, 1, true).await?;
    let row = match part {
        selection::Part::Observed { mut facts, .. } if facts.len() == 1 => match facts.remove(0) {
            ReplicationFact::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::AvailabilityGroup(row),
            )) => row,
            _ => return Err(invalid_data()),
        },
        selection::Part::Unavailable { error, .. } => return Err(error),
        _ => return Err(CollectionStop::SourceUnavailable.error()),
    };
    if row.database_id != Some(owner.database_id)
        || !culprit_mssql_knowledge::replication::confirms_local_secondary(
            owner.activity.writable,
            row.is_local,
            row.progress.is_primary,
            row.replica.as_ref().and_then(|replica| replica.role),
        )
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok((*row, at.ok_or_else(invalid_data)?))
}
