//! Bind the original SQL Server cache reader to its portable selection and host records.
use super::*;
use capture_budgets::retained_definitions as bounded_budget;
use culprit_core::{
    facts::mssql::{CacheBinding, bind_reader_work, cache_dataset},
    read_adapter::{BoundPagedReader, SnapshotSource},
};
use culprit_mssql::sql_parameter::SqlParameter as Parameter;
use culprit_mssql_provider::{CacheCapture, CacheRead, SourceReadMetrics};
use culprit_read::ReadBatch;
use scripted::cache::{self as native, CacheScript};
mod connected;
mod grants;
mod selected;
mod snapshots;

type Source = SnapshotSource<BoundPagedReader<CacheCapture, CacheBinding<SourceReadMetrics>>>;

fn bind(read: CacheRead, request: &CollectionRequest, script: CacheScript) -> (Source, Arc<ReadTrace>) {
    let (binding, focus) = CacheBinding::admit(request, read, bind_reader_work).unwrap();
    let (native, trace) = script.capture(read, &request.budget, focus).unwrap();
    (binding.bind(native, request).unwrap(), trace)
}
