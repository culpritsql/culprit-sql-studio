//! Bind the original SQL Server cache reader to its portable selection and host records.
use super::*;
use capture_budgets::retained_definitions as bounded_budget;
use culprit_core::facts::mssql::cache_dataset;
use culprit_mssql::sql_parameter::SqlParameter as Parameter;
use culprit_mssql_provider::CacheRead;
use culprit_read::ReadBatch;
use scripted::{StreamScript, cache as native};
mod connected;
mod grants;
mod selected;
mod snapshots;

type Source = Box<dyn TelemetrySource>;

fn bind(_read: CacheRead, request: &CollectionRequest, script: StreamScript) -> (Source, Arc<ReadTrace>) {
    let (driver, trace) = script.provider("fixture.invalid", 1433).unwrap();
    (MssqlBinding(driver).telemetry_source(culprit_core::TelemetryRequest::Ordinary(request)).unwrap(), trace)
}
