//! Bind the original SQL Server cache reader to its portable selection and host records.
use super::*;
use culprit_core::telemetry::NativeDataset;
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql::{
    plan_cache::reads::capture::retained_definitions::bounded_budget, sql_parameter::SqlParameter as Parameter,
};
use culprit_protocol::DatasetFields;
use culprit_read::ReadBatch;
use scripted::{StreamScript, cache as native};
mod connected;
mod grants;
pub(crate) mod selected;
mod snapshots;

type Source = Box<TelemetrySource>;

/// The reads of the whole cache, by the dataset that each of them fills.
type Cache = DatasetFields<MssqlDataset>;
const RUNTIME: Cache = DatasetFields::Native(MssqlDataset::CachedRuntime);
const DEFINITIONS: Cache = DatasetFields::Native(MssqlDataset::CachedDefinitions);
const RETAINED: Cache = DatasetFields::RetainedPlans;

fn dataset(cache: Cache) -> SnapshotDataset {
    cache.map_native(NativeDataset::Mssql)
}

fn bind(request: &CollectionRequest, script: StreamScript) -> (Source, Arc<ReadTrace>) {
    let (driver, trace) = script.provider("fixture.invalid", 1433).unwrap();
    (MssqlBinding::bind(driver).telemetry_source(crate::TelemetryRequest::Ordinary(request)).unwrap(), trace)
}
