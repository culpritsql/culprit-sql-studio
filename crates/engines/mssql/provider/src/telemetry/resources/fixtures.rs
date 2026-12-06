//! Exercise the same native reader and host projection that the installed SQL provider opens.
use super::*;
use crate::resources::test_support::FakeRead;
use culprit_core::{
    facts::mssql::{ResourceHistorySource, bind_reader_work},
    telemetry::CollectionRequest,
};
pub(super) type Source<S = DatabaseScope> = ResourceHistorySource<ResourceReader<FakeRead, S>>;

pub(super) fn database(io: FakeRead, request: &CollectionRequest) -> Source {
    bind(io, request, DatabaseScope { host: "fixture.invalid".into(), port: 1433 })
}

pub(super) fn bind<S: ResourceScope + Sync>(io: FakeRead, request: &CollectionRequest, scope: S) -> Source<S> {
    request.validate().unwrap();
    let selection = crate::telemetry::recipes::resource_history_selection(request).unwrap();
    ResourceHistorySource::new(Box::new(ResourceReader::new(io, selection, scope)), request, bind_reader_work)
}
