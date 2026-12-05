//! Only an authenticated original source can restore the selected counter population's native database proof.
use crate::telemetry::*;
use culprit_model::Result;
use culprit_model::locate_error;
use serde_json::Value;

pub fn restore(details: &mut Value, source: &CollectionDescription) -> Result<()> {
    source.restore_database_counter_reference(details)
}

impl CollectionDescription {
    pub(in crate::telemetry::publication) fn restore_database_counter_reference(
        &self,
        details: &mut Value,
    ) -> Result<()> {
        let selected = culprit_mssql::publication_references::uses_database_performance_identity(
            details.pointer("/properties/performance_profile").and_then(Value::as_str),
        );
        if !selected {
            return Ok(());
        }
        database_performance_context(self).map_err(|_| locate_error!(invalid()))?;
        let SourceObservation::Snapshot {
            header: None,
            scope:
                Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::DatabasePerformanceCountersScope {
                    native_database,
                    ..
                })),
            ..
        } = &self.observation
        else {
            return Err(locate_error!(invalid()));
        };
        let identity = details.get_mut("identity").ok_or_else(|| locate_error!(invalid()))?;
        if *identity
            != culprit_mssql::publication_references::database_reference(
                native_database,
                crate::telemetry::catalog::local_time,
            )?
        {
            return Err(locate_error!(invalid()));
        }
        *identity = serde_json::to_value(native_database).map_err(|_| locate_error!(invalid()))?;
        Ok(())
    }
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
