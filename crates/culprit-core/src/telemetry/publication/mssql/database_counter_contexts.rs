//! Only an authenticated original source can restore the selected counter population's native database proof.
use crate::telemetry::*;
use culprit_model::Result;
use culprit_model::locate_error;
use serde_json::{Value, json};

pub(crate) fn project(identity: &NativeIdentity) -> Result<Value> {
    if !validate_database_performance_identity(identity) {
        return Err(locate_error!(invalid(), "evidence.database_counter_projection.native_identity"));
    }
    Ok(json!({"key":identity.key()?}))
}
pub fn restore(details: &mut Value, source: &CollectionDescription) -> Result<()> {
    let selected = details.pointer("/properties/performance_profile").and_then(Value::as_str)
        == Some(DATABASE_PERFORMANCE_COUNTER_PROFILE);
    if !selected {
        return Ok(());
    }
    database_performance_context(source).map_err(|_| locate_error!(invalid()))?;
    let SourceObservation::Snapshot {
        header: None,
        scope:
            Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::DatabasePerformanceCountersScope {
                native_database,
                ..
            })),
        ..
    } = &source.observation
    else {
        return Err(locate_error!(invalid()));
    };
    let identity = details.get_mut("identity").ok_or_else(|| locate_error!(invalid()))?;
    if *identity != project(native_database)? {
        return Err(locate_error!(invalid()));
    }
    *identity = serde_json::to_value(native_database).map_err(|_| locate_error!(invalid()))?;
    Ok(())
}
fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
