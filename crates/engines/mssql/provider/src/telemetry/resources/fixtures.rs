//! Exercise the same native reader and host projection that the installed SQL provider opens.
use super::*;
use crate::resources::test_support::FakeRead;
use culprit_core::{
    facts::mssql::{RetainedHistorySource, bind_reader_work},
    telemetry::CollectionRequest,
};
pub(super) type Source<S = DatabaseScope> = RetainedHistorySource<ResourceReader<FakeRead, S>>;

pub(super) fn database(io: FakeRead, request: &CollectionRequest) -> Source {
    bind(io, request, DatabaseScope { host: "fixture.invalid".into(), port: 1433 })
}

pub(super) fn bind<S: ResourceScope + Sync>(io: FakeRead, request: &CollectionRequest, scope: S) -> Source<S> {
    request.validate().unwrap();
    let selection =
        ResourceHistorySelection::new(request.subject.clone(), request.bounds().unwrap(), request.budget.clone())
            .unwrap();
    RetainedHistorySource::resources(Box::new(ResourceReader::new(io, selection, scope)), request, bind_reader_work)
}
