//! Settle one replication observation against the scan clock and collection lifecycle.
use crate::{
    pressure::PressureReading,
    read::{NativeRead, invalid_data},
};
#[cfg(test)]
use crate::{read::ReadError, value::Rec};
use culprit_model::{Coverage, Result, catalog::Setting, resources::Replica};
pub(crate) use culprit_mssql_knowledge::replication::reads::*;
use culprit_mssql_knowledge::replication::samples::OwnedSample;
use culprit_protocol::CollectionStop;
#[cfg(test)]
pub(crate) mod authority;
#[cfg(test)]
pub(crate) mod azure_state;
#[cfg(test)]
pub(crate) mod hyperscale;
#[cfg(test)]
mod native;
#[cfg(test)]
mod selection;

fn record_application_result(coverage: &mut Coverage, result: Result<Vec<OwnedSample>>) -> Vec<Replica> {
    let Some(rows) = coverage.read_rows(&crate::sources::REPLICATION, result) else { return vec![] };
    if rows.iter().any(|row| !row.direction_observed()) {
        coverage.partial(
            &crate::sources::REPLICATION,
            culprit_model::message!("provider.mssql.replication.direction_unknown"),
        );
    }
    rows.iter().filter_map(OwnedSample::scan_summary).collect()
}
fn record_local_role(settings: &mut Vec<Setting>, facts: &[OwnedSample]) {
    let secondary = facts.iter().any(OwnedSample::is_local_secondary);
    if secondary && !settings.iter().any(|value| value.name == culprit_model::catalog::REPLICA_SETTING) {
        settings.push(Setting {
            name: culprit_model::catalog::REPLICA_SETTING.into(),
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

pub(crate) async fn collect_from<R: NativeRead>(
    reader: &mut R,
    edition: i64,
    grant_hint: &str,
    settings: &mut Vec<Setting>,
    pressure: &mut Option<PressureReading>,
) -> Coverage {
    use culprit_mssql_knowledge::replication::scan::ReplicationRead;
    use culprit_protocol::{ObservationReadContext, SourceShutdown};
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
        let raw = ReplicationRead { context, sources, observations };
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
            pressure.get_or_insert_with(PressureReading::default).replication = Some(Box::new(raw));
        }
        Err(error) => coverage.source_failed(&crate::sources::REPLICATION, &error),
    }
    coverage
}

#[cfg(test)]
pub(crate) mod tests;
