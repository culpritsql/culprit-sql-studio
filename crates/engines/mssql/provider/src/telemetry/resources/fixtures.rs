//! Exercise the native resource-history reader directly over scripted reads.
use super::*;
use crate::resources::test_support::FakeRead;
use chrono::{DateTime, Utc};

pub(super) type Reader<S = DatabaseScope> = ResourceReader<FakeRead, S>;

pub(super) fn bounds() -> (DateTime<Utc>, DateTime<Utc>) {
    (
        DateTime::parse_from_rfc3339("2020-01-01T06:00:00Z").unwrap().with_timezone(&Utc),
        DateTime::parse_from_rfc3339("2020-01-01T06:01:00Z").unwrap().with_timezone(&Utc),
    )
}

pub(super) fn database(io: FakeRead, budget: CollectionBudget) -> Reader {
    bind(io, CollectionSubject::Database, budget, DatabaseScope { host: "fixture.invalid".into(), port: 1433 })
}

pub(super) fn bind<S: ResourceScope + Sync>(
    io: FakeRead,
    subject: CollectionSubject,
    budget: CollectionBudget,
    scope: S,
) -> Reader<S> {
    let selection = ResourceHistorySelection::new(subject, bounds(), budget).unwrap();
    ResourceReader::new(io, selection, scope)
}
