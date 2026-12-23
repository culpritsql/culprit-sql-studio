//! Bind frozen requests to scripted sessions, and give the table test one script for each kind of server.
use super::*;
use crate::{
    resources::test_support::{FakeRead, traced::ReadTrace},
    telemetry::held::tests::Captured,
};
use culprit_mssql_knowledge::{
    catalog::reads::settings::capture::SettingsRequest,
    resources::reads::history::pool::settings::capture::PoolSettingsRequest,
    safety::{Admission, Owner},
};
use culprit_protocol::{CollectionBudget, CollectionSubject};

mod pool_settings;

/// An unprofiled read of a server at the address that the fixtures' identities name.
pub(in crate::telemetry) fn opening(subject: CollectionSubject, budget: CollectionBudget) -> Opening {
    Opening { subject, budget, host: "fixture.invalid".into(), port: 1433, approval: None }
}

type Replies = Vec<crate::read::ReadResult<Vec<crate::value::Rec>>>;

/// Observe, confirm and close as a capture does, within the budget that the row allows, for each owner it admits.
async fn captured<D: FrozenRequest + Clone>(
    read: &CaptureRead,
    request: D,
    script: impl Fn(Owner) -> (CollectionSubject, Replies),
    sources: fn(&Frame<D>) -> Vec<String>,
) -> Vec<Captured> {
    let Admission::State(owners) = read.sql.admission else { panic!("{} isn't a read of current state", read.id) };
    let budget = crate::capture_budgets::bind(read.limit, &CollectionBudget::default());
    let native = crate::capture_budgets::after_setup(budget.clone()).unwrap();
    let mut captured = Vec::new();
    for owner in owners {
        let (subject, replies) = script(*owner);
        let (io, trace) = FakeRead::new(replies).with_generation(1).with_query_limit(native.max_queries).traced();
        let mut capture = on_session(io, request.clone(), opening(subject, budget.clone())).unwrap();
        let frame = capture.observe().await.unwrap();
        assert!(capture.verify().await.unwrap());
        assert_eq!(capture.close().await, culprit_protocol::SourceShutdown::Quiescent);
        let statements = trace.calls().into_iter().map(|call| call.sql).collect();
        captured.push(Captured { server: format!("{owner:?}"), statements, sources: sources(&frame) });
    }
    captured
}

pub(in crate::telemetry) async fn settings(read: &CaptureRead) -> Vec<Captured> {
    use crate::telemetry::state::{settings::tests as local, tests as azure};
    let script = |owner| match owner {
        Owner::LocalDatabase => (CollectionSubject::Database, local::replies()),
        _ => (CollectionSubject::Database, azure::settings_replies()),
    };
    captured(read, SettingsRequest, script, |frame| frame.coverage.iter().map(|row| row.source.clone()).collect()).await
}

pub(in crate::telemetry) async fn pool_settings(read: &CaptureRead) -> Vec<Captured> {
    let script = |_| (pool_settings::pool_subject(), pool_settings::replies());
    captured(read, PoolSettingsRequest, script, |frame| vec![frame.coverage.source.clone()]).await
}
