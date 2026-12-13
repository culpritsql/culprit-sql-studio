use super::{EngineFact, mysql::MysqlRecords, postgres::PostgresRecords};
use crate::telemetry::{SourceObservation, publication};
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use publication::MssqlPreparedFact;
use serde_json::Value;

impl EngineFact {
    pub(crate) fn project_observation(&self, source: &SourceObservation) -> Result<Value> {
        match self {
            Self::Clickhouse(fact) => {
                let invalid = || {
                    culprit_model::locate_error!(
                        DeliveryProblem::Integrity.error(),
                        "evidence.publication_context.clickhouse_fact"
                    )
                };
                let SourceObservation::Snapshot { snapshot, header: None, .. } = source else {
                    return Err(invalid());
                };
                publication::serialize(fact.published_investigation(snapshot)?.ok_or_else(invalid)?)
            }
            Self::Mssql(fact) => {
                let projected = match source {
                    SourceObservation::SampleHistory { header, .. } => {
                        return publication::serialize(fact.published_history(header)?);
                    }
                    SourceObservation::Snapshot { snapshot, header: None, .. } => fact.published_snapshot(snapshot)?,
                    _ => None,
                };
                publication::serialize(projected.ok_or_else(|| {
                    culprit_model::locate_error!(
                        DeliveryProblem::Integrity.error(),
                        "evidence.publication_context.mssql_fact"
                    )
                })?)
            }
            Self::Mysql(fact) => fact.project_observation(source),
            Self::Postgres(fact) => fact.project_observation(source),
            Self::Sqlite(_) => Err(culprit_model::locate_error!(
                DeliveryProblem::Integrity.error(),
                "evidence.publication_context.sqlite_fact"
            )),
            Self::Yugabyte(_) => Err(culprit_model::locate_error!(
                DeliveryProblem::Integrity.error(),
                "evidence.publication_context.yugabyte_fact"
            )),
        }
    }

    pub(crate) fn prepare_publication(&self, row: &mut publication::PreparedNative) -> Result<()> {
        match self {
            Self::Mssql(fact) => fact.prepare_publication(row),
            Self::Postgres(fact) => fact.prepare_publication(row),
            Self::Clickhouse(_) | Self::Mysql(_) | Self::Sqlite(_) | Self::Yugabyte(_) => Ok(()),
        }
    }
}
