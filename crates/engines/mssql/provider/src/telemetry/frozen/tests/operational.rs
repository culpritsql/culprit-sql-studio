//! What a database, a server and a pool answer when every family of their current state can be read.
use super::*;
use crate::telemetry::state::{local_operational, pool_operational, shared_tests, tests};
use crate::value::{Rec, Val};
use culprit_mssql_knowledge::resources::reads::schedulers::fixture::fixture_columns;
use culprit_mssql_knowledge::{
    operations::reads::current::OperationalRequest,
    resources::{native_fields::MssqlNativeField, schedulers::MSSQL_SCHEDULER_FIELDS},
};

/// The same server with only the scheduler columns that every version has.
fn with_fewer_scheduler_columns(mut replies: Replies) -> Replies {
    let every = fixture_columns().len();
    let columns = replies.iter().position(|reply| reply.as_ref().is_ok_and(|rows| rows.len() == every)).unwrap();
    let (required, missing): (Vec<&MssqlNativeField>, Vec<_>) =
        MSSQL_SCHEDULER_FIELDS.iter().partition(|field| field.required_column);
    let named = required.iter().map(|field| Rec::of(&[("name", Val::Text(field.name.into()))]));
    replies[columns] = Ok(named.collect());
    let Ok(rows) = &replies[columns + 1] else { panic!("a row of schedulers") };
    let missing = missing.iter().map(|field| (field.name, Val::Null)).collect::<Vec<_>>();
    replies[columns + 1] = Ok(vec![crate::resources::test_support::replace(&rows[0], &missing)]);
    replies
}

pub(in crate::telemetry) async fn operational(read: &CaptureRead) -> Vec<Captured> {
    let layouts = |replies: fn() -> Replies| vec![replies(), with_fewer_scheduler_columns(replies())];
    let script = |owner| match owner {
        Owner::LocalDatabaseAndLogRates => {
            (CollectionSubject::Database, vec![local_operational::tests::replies_of_every_family()])
        }
        Owner::AzureDatabaseAndLogRates => (CollectionSubject::Database, tests::operational_replies().into()),
        Owner::PoolProcess => (pool_operational::pool_subject(), layouts(pool_operational::replies)),
        _ => (shared_tests::subject(), layouts(shared_tests::operational_replies)),
    };
    let sources = |frame: &Frame<OperationalRequest>| frame.sources.iter().map(|row| row.source.clone()).collect();
    captured(read, OperationalRequest, script, sources).await
}
