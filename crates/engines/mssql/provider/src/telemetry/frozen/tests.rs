//! Bind frozen requests to scripted sessions, and give the table test one script for each kind of server.
use super::*;
use crate::{
    activity::ActivityApproval,
    resources::test_support::{FakeRead, traced::ReadTrace},
    telemetry::held::tests::Captured,
};
use culprit_mssql_knowledge::{
    catalog::reads::{missing_indexes::capture::MissingIndexesRequest, settings::capture::SettingsRequest},
    local_point::LocalPoint,
    operations::reads::cleanup::CleanupRequest,
    query_store::snapshot::QueryPlanPoint,
    resources::reads::history::pool::settings::capture::PoolSettingsRequest,
    resources::{counter_capture::CounterRead, processor_capture::ProcessorRead},
    safety::{Admission, Owner},
};
use culprit_protocol::{CollectionBudget, CollectionSubject};

pub(in crate::telemetry) mod cache_entry;
mod cleanup;
mod full_text;
pub(in crate::telemetry) mod objects;
pub(in crate::telemetry) mod operational;
mod pool_settings;
mod tuning;

/// An unprofiled read of a server at the address that the fixtures' identities name.
pub(in crate::telemetry) fn opening(subject: CollectionSubject, budget: CollectionBudget) -> Opening {
    Opening { subject, budget, host: "fixture.invalid".into(), port: 1433, approval: None }
}

/// A capture of a scripted server, and what it sent.
pub(in crate::telemetry) struct Scripted<D: FrozenRequest> {
    capture: FrozenCapture<D>,
    pub(in crate::telemetry) trace: Arc<ReadTrace>,
}

impl<D: FrozenRequest> std::ops::Deref for Scripted<D> {
    type Target = dyn NativeFrozenCapture<Frame = Frame<D>, Work = SourceReadMetrics>;
    fn deref(&self) -> &Self::Target {
        &*self.capture
    }
}

impl<D: FrozenRequest> std::ops::DerefMut for Scripted<D> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut *self.capture
    }
}

/// Open a declared recipe on a scripted server, with what is left for its reads once its session is set up.
pub(in crate::telemetry) fn scripted<D: FrozenRequest>(
    id: &str,
    io: FakeRead,
    request: D,
    subject: &CollectionSubject,
    caller: &CollectionBudget,
    approval: Option<ActivityApproval>,
) -> Result<Scripted<D>> {
    let budget = crate::capture_budgets::bounded(id, caller);
    let queries = crate::capture_budgets::after_setup(budget.clone())?.max_queries;
    let (io, trace) = io.with_query_limit(queries).traced();
    let approval = approval.as_ref().map(ActivityApproval::binding);
    let capture = on_session(io, request, Opening { approval, ..opening(subject.clone(), budget) })?;
    Ok(Scripted { capture, trace })
}

type Replies = Vec<crate::read::ReadResult<Vec<crate::value::Rec>>>;

/// Observe, confirm and close as a capture does, for each owner that the row admits. An owner can have more than one
/// script, because what a server supports can change the statements.
async fn captured<D: FrozenRequest + Clone>(
    read: &CaptureRead,
    request: D,
    script: impl Fn(Owner) -> (CollectionSubject, Vec<Replies>),
    sources: fn(&Frame<D>) -> Vec<String>,
) -> Vec<Captured> {
    let Admission::State(owners) = read.sql.admission else { panic!("{} isn't a read of current state", read.id) };
    let mut captured = Vec::new();
    for owner in owners {
        let (subject, servers) = script(*owner);
        for replies in servers {
            captured.push(capture(read, request.clone(), &subject, (format!("{owner:?}"), replies), sources).await);
        }
    }
    captured
}

async fn capture<D: FrozenRequest>(
    read: &CaptureRead,
    request: D,
    subject: &CollectionSubject,
    (server, replies): (String, Replies),
    sources: fn(&Frame<D>) -> Vec<String>,
) -> Captured {
    let io = FakeRead::new(replies).with_generation(1);
    capture_from(read, request, subject, (server, io), sources).await
}

async fn capture_from<D: FrozenRequest>(
    read: &CaptureRead,
    request: D,
    subject: &CollectionSubject,
    (server, io): (String, FakeRead),
    sources: fn(&Frame<D>) -> Vec<String>,
) -> Captured {
    let mut capture = scripted(read.id, io, request, subject, &Default::default(), None).unwrap();
    let frame = capture.observe().await.unwrap();
    assert!(capture.verify().await.unwrap());
    assert_eq!(capture.close().await, culprit_protocol::SourceShutdown::Quiescent);
    let statements = capture.trace.calls().into_iter().map(|call| call.sql).collect();
    Captured { server, statements, sources: sources(&frame) }
}

pub(in crate::telemetry) async fn settings(read: &CaptureRead) -> Vec<Captured> {
    use crate::telemetry::state::{settings::tests as local, tests as azure};
    let script = |owner| match owner {
        Owner::LocalDatabase => (CollectionSubject::Database, vec![local::replies()]),
        _ => (CollectionSubject::Database, vec![azure::settings_replies()]),
    };
    captured(read, SettingsRequest, script, |frame| frame.coverage.iter().map(|row| row.source.clone()).collect()).await
}

pub(in crate::telemetry) async fn pool_settings(read: &CaptureRead) -> Vec<Captured> {
    let script = |_| (pool_settings::pool_subject(), vec![pool_settings::replies()]);
    captured(read, PoolSettingsRequest, script, |frame| vec![frame.coverage.source.clone()]).await
}

pub(in crate::telemetry) async fn counters(read: &CaptureRead) -> Vec<Captured> {
    use crate::telemetry::state::{memory_failure_tests, pool_current, shared_tests, tests, wait_counters};
    let failures = read.id == "mssql.memory-failures";
    let script = |owner| match owner {
        Owner::Instance if failures => (shared_tests::subject(), vec![memory_failure_tests::instance_replies()]),
        Owner::Instance => (shared_tests::subject(), vec![wait_counters::tests::replies(3)]),
        Owner::Pool => (memory_failure_tests::subject(), vec![memory_failure_tests::pool_replies()]),
        Owner::CurrentPool => (pool_current::tests::subject(), vec![pool_current::tests::replies()]),
        _ => (CollectionSubject::Database, vec![tests::point_replies(Ok(vec![pool_current::tests::wait()]))]),
    };
    let request = if failures { CounterRead::MemoryFailures } else { CounterRead::Waits };
    captured(read, request, script, |frame| vec![frame.coverage.source.clone()]).await
}

pub(in crate::telemetry) async fn processors(read: &CaptureRead) -> Vec<Captured> {
    use crate::telemetry::state::{numa_node_tests, process_cpu, shared_tests::subject};
    let sources = |frame: &Frame<ProcessorRead>| frame.sources.iter().map(|row| row.source.clone()).collect();
    if read.id == "mssql.process-cpu" {
        let script = |_| (subject(), vec![process_cpu::tests::replies()]);
        return captured(read, ProcessorRead::ProcessCpu, script, sources).await;
    }
    let script = |_| (subject(), [true, false].map(numa_node_tests::layout_replies).into());
    captured(read, ProcessorRead::NumaNodes, script, sources).await
}

pub(in crate::telemetry) async fn local_point(read: &CaptureRead) -> Vec<Captured> {
    use crate::telemetry::state::{database_counters, suspect_pages};
    let sources = |frame: &Frame<LocalPoint>| vec![frame.coverage.source.clone()];
    let (point, replies): (_, fn() -> Replies) = if read.id == "mssql.suspect-pages" {
        (LocalPoint::SuspectPages, suspect_pages::tests::replies)
    } else {
        (LocalPoint::DatabasePerformanceCounters, database_counters::tests::replies)
    };
    captured(read, point, |_| (CollectionSubject::Database, vec![replies()]), sources).await
}

pub(in crate::telemetry) async fn missing_indexes(read: &CaptureRead) -> Vec<Captured> {
    use crate::telemetry::state::tests::{missing_index_replies, native_catalog};
    let script = |owner| match owner {
        Owner::LocalDatabase => (CollectionSubject::Database, vec![native_catalog::replies()]),
        _ => (CollectionSubject::Database, vec![missing_index_replies(true, true, true)]),
    };
    captured(read, MissingIndexesRequest, script, |frame| vec![frame.coverage.source.clone()]).await
}

pub(in crate::telemetry) async fn query_plan(read: &CaptureRead) -> Vec<Captured> {
    use crate::telemetry::state::tests::cache_summary_replies;
    let sources = |frame: &Frame<QueryPlanPoint>| frame.sources.iter().map(|row| row.source.clone()).collect();
    if read.id == "mssql.plan-cache-summary" {
        let script = |_| (CollectionSubject::Database, vec![cache_summary_replies()]);
        return captured(read, QueryPlanPoint::CacheSummary, script, sources).await;
    }
    let script = |owner| {
        let (replies, layout): (fn() -> Replies, _) = match owner {
            Owner::LocalDatabase => (tuning::replies, 6),
            _ => (tuning::azure_replies, 4),
        };
        let servers = tuning::layouts().map(|row| {
            let mut replies = replies();
            replies[layout] = Ok(vec![row]);
            replies
        });
        (CollectionSubject::Database, servers.collect())
    };
    captured(read, QueryPlanPoint::Tuning, script, sources).await
}

pub(in crate::telemetry) async fn cleanup(read: &CaptureRead) -> Vec<Captured> {
    let sources = |frame: &Frame<CleanupRequest>| frame.sources.iter().map(|row| row.source.clone()).collect();
    let mut captures = Vec::new();
    for (server, replies) in [("a server", cleanup::replies(true)), ("Azure SQL Database", cleanup::azure_replies())] {
        let script = (server.to_owned(), replies);
        captures.push(capture(read, CleanupRequest, &CollectionSubject::Database, script, sources).await);
    }
    captures
}

/// A frame of one object or of one log has one source, which Core gives it.
fn given_by_core(read: &CaptureRead) -> Vec<String> {
    read.sources.iter().map(|source| (*source).to_owned()).collect()
}
