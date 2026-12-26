//! Bind the original SQL Server cache reader to its portable selection and host records.
use super::*;
use crate::captures::cache_dataset;
use culprit_mssql::{
    plan_cache::reads::capture::retained_definitions::bounded_budget, sql_parameter::SqlParameter as Parameter,
};
use culprit_mssql_provider::CacheRead;
use culprit_read::ReadBatch;
use scripted::{StreamScript, cache as native};
mod connected;
mod grants;
pub(crate) mod selected;
mod snapshots;

type Source = Box<TelemetrySource>;

fn bind(_read: CacheRead, request: &CollectionRequest, script: StreamScript) -> (Source, Arc<ReadTrace>) {
    let (driver, trace) = script.provider("fixture.invalid", 1433).unwrap();
    (
        MssqlBinding(driver).telemetry_source(culprit_provider_contract::TelemetryRequest::Ordinary(request)).unwrap(),
        trace,
    )
}
