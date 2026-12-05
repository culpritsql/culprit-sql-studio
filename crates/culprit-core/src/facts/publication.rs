use super::EngineFact;
use crate::telemetry::{SourceObservation, publication::PublishedScope};
use culprit_model::Result;
use serde_json::Value;

impl EngineFact {
    pub(crate) fn project_observation(&self, source: &SourceObservation) -> Result<Value> {
        match self {
            Self::Clickhouse(fact) => fact.project_observation(source),
            Self::Mssql(fact) => fact.project_observation(source),
            Self::Mysql(fact) => fact.project_observation(source),
            Self::Postgres(fact) => fact.project_observation(source),
            Self::Sqlite(fact) => fact.project_observation(source),
            Self::Yugabyte(fact) => fact.project_observation(source),
        }
    }

    pub(crate) fn prepare_publication(&self, row: &mut Value) -> Result<()> {
        match self {
            Self::Mssql(fact) => fact.prepare_publication(row),
            Self::Postgres(fact) => fact.prepare_publication(row),
            Self::Clickhouse(_) | Self::Mysql(_) | Self::Sqlite(_) | Self::Yugabyte(_) => Ok(()),
        }
    }
}
