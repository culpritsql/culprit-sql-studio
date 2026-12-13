use super::{EngineFact, postgres::PostgresRecords};
use crate::telemetry::{ActivityCaptureHeader, SourceObservation, SourceReadExecutionScope, publication};
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use publication::{MssqlPreparedFact, serialize};
use serde_json::Value;

impl EngineFact {
    pub(crate) fn project_observation(&self, source: &SourceObservation) -> Result<Value> {
        let invalid = || self.invalid_publication_scope();
        match (self, source) {
            (Self::Mssql(fact), SourceObservation::SampleHistory { header, .. }) => {
                serialize(fact.published_history(header)?)
            }
            (
                Self::Postgres(fact),
                SourceObservation::Activity {
                    snapshot,
                    header: Some(ActivityCaptureHeader::FocusedBlocking { result }),
                    ..
                },
            ) if fact.publishes_blocking_context() => serialize(result.published_context(snapshot)?),
            (
                Self::Mysql(fact),
                SourceObservation::Activity {
                    snapshot, header: Some(ActivityCaptureHeader::SourceRead(header)), ..
                },
            ) => {
                let question = source.source_read_question().ok_or_else(invalid)?;
                let execution = SourceReadExecutionScope::from_context(question, &header.execution)?;
                let context = fact.metadata_lock_context().ok_or_else(invalid)?;
                let keys = header.published_keys(execution.key()?)?;
                serialize(context.published_context(snapshot, keys)?)
            }
            (_, SourceObservation::Snapshot { snapshot, header: None, .. }) => match self {
                Self::Clickhouse(fact) => serialize(fact.published_investigation(snapshot)?.ok_or_else(invalid)?),
                Self::Mssql(fact) => serialize(fact.published_snapshot(snapshot)?.ok_or_else(invalid)?),
                Self::Mysql(fact) => serialize(fact.published_snapshot(snapshot).ok_or_else(invalid)?),
                Self::Postgres(fact) => serialize(fact.published_snapshot(snapshot).ok_or_else(invalid)?),
                Self::Sqlite(_) | Self::Yugabyte(_) => Err(invalid()),
            },
            _ => Err(invalid()),
        }
    }

    fn invalid_publication_scope(&self) -> culprit_model::Error {
        let error = DeliveryProblem::Integrity.error();
        match self {
            Self::Clickhouse(_) => culprit_model::locate_error!(error, "evidence.publication_context.clickhouse_fact"),
            Self::Mssql(_) => culprit_model::locate_error!(error, "evidence.publication_context.mssql_fact"),
            Self::Mysql(_) => culprit_model::locate_error!(error, "evidence.publication_context.mysql_fact"),
            Self::Postgres(_) => culprit_model::locate_error!(error, "evidence.publication_context.postgres_fact"),
            Self::Sqlite(_) => culprit_model::locate_error!(error, "evidence.publication_context.sqlite_fact"),
            Self::Yugabyte(_) => culprit_model::locate_error!(error, "evidence.publication_context.yugabyte_fact"),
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
