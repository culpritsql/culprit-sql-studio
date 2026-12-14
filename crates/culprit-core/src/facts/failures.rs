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

    pub fn restore<'row>(&self, observations: impl IntoIterator<Item = &'row Observation>) -> Result<EngineFact> {
        let source = self.acquisition.source();
        Ok(match self.family {
            FailureHistory::ExtendedEvents => {
                let rows = native_failure_rows(source, observations, |fact| {
                    let EngineFact::Mssql(native) = fact else { return None };
                    native.failure_point()
                })?;
                self.acquisition.restore(rows)?.into()
            }
            FailureHistory::PostgresLog => {
                let rows = native_failure_rows(source, observations, EngineFact::postgres_failure_point)?;
                self.acquisition.restore(rows)?.into()
            }
            FailureHistory::MysqlErrorLog => {
                let rows = native_failure_rows(source, observations, EngineFact::mysql_failure_point)?;
                self.acquisition.restore(rows)?.into()
            }
        })
    }
}
