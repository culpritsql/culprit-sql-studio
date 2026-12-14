//! Select a native event family once for the capture, including an empty read.
use super::{EngineFact, native_failure_rows};
use crate::{
    Observation,
    telemetry::{CollectionDescription, SourceObservation},
};
use culprit_model::Result;
use culprit_protocol::{CollectionTarget, source_observation::FailureAcquisition};

/// The same event binding selects an archive decoder and the owners that
/// can supply a diagnostic history. Empty histories still require this proof.
pub(crate) enum FailureHistory {
    ExtendedEvents,
    PostgresLog,
    MysqlErrorLog,
}

impl FailureHistory {
    pub(crate) fn for_engine(engine: &culprit_model::EngineId) -> Option<Self> {
        if culprit_mssql::native_failures::owns_failure_history(engine) {
            Some(Self::ExtendedEvents)
        } else if culprit_postgres_knowledge::native_failures::owns_failure_history(engine) {
            Some(Self::PostgresLog)
        } else if culprit_mysql_knowledge::native_failures::owns_failure_history(engine) {
            Some(Self::MysqlErrorLog)
        } else {
            None
        }
    }
}

pub struct NativeFailureRead<'a> {
    family: FailureHistory,
    acquisition: FailureAcquisition<'a>,
}

impl<'a> NativeFailureRead<'a> {
    pub fn bind(source: &'a CollectionDescription) -> Option<Self> {
        let acquisition = SourceObservation::failure_acquisition(source)?;
        let family = FailureHistory::for_engine(acquisition.engine())?;
        if let CollectionTarget::Database(database) = &source.target
            && !culprit_mssql::native_failures::extended_events::owns_database_events(database, &source.source)
        {
            return None;
        }
        Some(Self { family, acquisition })
    }

    pub(crate) fn accepts(&self, row: &Observation) -> bool {
        let Some(fact) = row.native_failure_fact(self.acquisition.coverage()) else { return false };
        match self.family {
            FailureHistory::ExtendedEvents => fact.mssql_failure_point().is_some(),
            FailureHistory::PostgresLog => fact.postgres_failure_point().is_some(),
            FailureHistory::MysqlErrorLog => fact.mysql_failure_point().is_some(),
        }
    }

    pub(crate) fn incident(
        &self,
        record: &crate::telemetry::TelemetryRecord,
    ) -> Option<crate::telemetry::DiagnosticOriginalCondition> {
        let crate::telemetry::TelemetryRecord::Operational(row) = record else { return None };
        row.native_failure_fact(self.acquisition.coverage())?.original_failure(self.acquisition.engine())
    }

    pub fn restore<'row>(&self, observations: impl IntoIterator<Item = &'row Observation>) -> Result<EngineFact> {
        let coverage = self.acquisition.coverage();
        Ok(match self.family {
            FailureHistory::ExtendedEvents => {
                let rows = native_failure_rows(coverage, observations, EngineFact::mssql_failure_point)?;
                self.acquisition.restore(rows)?.into()
            }
            FailureHistory::PostgresLog => {
                let rows = native_failure_rows(coverage, observations, EngineFact::postgres_failure_point)?;
                self.acquisition.restore(rows)?.into()
            }
            FailureHistory::MysqlErrorLog => {
                let rows = native_failure_rows(coverage, observations, EngineFact::mysql_failure_point)?;
                self.acquisition.restore(rows)?.into()
            }
        })
    }
}
