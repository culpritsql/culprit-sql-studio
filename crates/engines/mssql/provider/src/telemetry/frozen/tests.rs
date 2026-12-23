//! Bind frozen requests to scripted sessions, and give the table test one script for each kind of server.
use super::*;
use crate::{
    activity::ActivityApproval,
    resources::test_support::{FakeRead, replace, traced::ReadTrace},
    telemetry::held::tests::Captured,
    value::Val,
};
use culprit_mssql_knowledge::{
    agent_jobs::reads::inventory::AgentJobsRequest,
    backup_history::reads::BackupHistoryRequest,
    catalog::reads::{missing_indexes::capture::MissingIndexesRequest, settings::capture::SettingsRequest},
    local_point::LocalPoint,
    native_failures::reads::NativeFailuresRequest,
    operations::{change_capture::MssqlChangeCaptureFamily, reads::cleanup::CleanupRequest},
    query_store::snapshot::QueryPlanPoint,
    replication::reads::capture::ReplicationRequest,
    resources::reads::history::pool::settings::capture::PoolSettingsRequest,
    resources::{counter_capture::CounterRead, processor_capture::ProcessorRead},
    safety::{Admission, Owner},
};
use culprit_protocol::{CollectionBudget, CollectionSubject};

mod backup_history;
pub(in crate::telemetry) mod cache_entry;
mod change_capture;
mod cleanup;
mod full_text;
pub(in crate::telemetry) mod objects;
pub(in crate::telemetry) mod operational;
mod pool_settings;
mod tuning;

/// An unprofiled read of a server at the address that the fixtures' identities name.
pub(crate) fn opening(subject: CollectionSubject, budget: CollectionBudget) -> Opening {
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

/// Every server that the script answers for, by name.
async fn servers<D: FrozenRequest + Clone>(
    read: &CaptureRead,
    request: D,
    servers: Vec<(&str, CollectionSubject, Replies)>,
    sources: fn(&Frame<D>) -> Vec<String>,
) -> Vec<Captured> {
    let mut captures = Vec::new();
    for (server, subject, replies) in servers {
        captures.push(capture(read, request.clone(), &subject, (server.to_owned(), replies), sources).await);
    }
    captures
}

pub(in crate::telemetry) async fn agent_jobs(read: &CaptureRead) -> Vec<Captured> {
    use crate::jobs::tests::fixtures::{request, server};
    use culprit_mssql_knowledge::agent_jobs::MssqlAgentObject::{Activity, Services, Sessions};
    use culprit_mssql_knowledge::agent_jobs::reads::fixture::azure;
    let instance = || request().0;
    let scripts = vec![
        ("SQL Server 2019", instance(), server("15", None)),
        ("SQL Server 2022 without job activity", instance(), server("16", Some(Activity))),
        ("a server without agent sessions", instance(), server("15", Some(Sessions))),
        ("a server without its services", instance(), server("15", Some(Services))),
        ("Azure SQL Database", CollectionSubject::Database, azure()),
    ];
    servers(read, AgentJobsRequest, scripts, |frame| frame.sources.iter().map(|row| row.source.clone()).collect()).await
}

pub(in crate::telemetry) async fn backup_history(read: &CaptureRead) -> Vec<Captured> {
    use culprit_mssql_knowledge::backup_history::fixture::{azure_row, msdb_row};
    let scripts = vec![
        ("a server", CollectionSubject::Database, backup_history::replies(3, vec![msdb_row()])),
        ("Azure SQL Database", CollectionSubject::Database, backup_history::replies(5, vec![azure_row()])),
    ];
    servers(read, BackupHistoryRequest, scripts, |frame| vec![frame.coverage.source.clone()]).await
}

pub(in crate::telemetry) async fn change_capture(read: &CaptureRead) -> Vec<Captured> {
    use crate::telemetry::held::tests::server::{Answer, Server};
    use culprit_mssql_knowledge::operations::reads::{cdc, change_feed};
    let (family, rows): (_, [Answer; 3]) = if read.id == "mssql.cdc" {
        use cdc::fixture::{error_row, scan_row, status_row};
        let scans: Answer = (&[cdc::sql::SCANS], vec![scan_row()]);
        let errors: Answer = (&[cdc::sql::ERRORS], vec![error_row()]);
        (MssqlChangeCaptureFamily::Cdc, [(&["AS scan_layout"], vec![status_row()]), scans, errors])
    } else {
        use change_feed::fixture::{availability_row, error_row, scan_row};
        let scans: Answer = (&[change_feed::sql::SCANS], vec![scan_row()]);
        let errors: Answer = (&[change_feed::sql::ERRORS], vec![error_row()]);
        (MssqlChangeCaptureFamily::ChangeFeed, [(&["AS scan_layout"], vec![availability_row()]), scans, errors])
    };
    let mut captures = Vec::new();
    for server in [Server::Boxed(16), objects::AZURE] {
        let answers = rows.iter().map(|(parts, rows)| {
            let row = replace(&rows[0], &[("database_id", Val::Int(7))]);
            (*parts, objects::at_the_proof(&row))
        });
        let sources =
            |frame: &Frame<MssqlChangeCaptureFamily>| frame.sources.iter().map(|row| row.source.clone()).collect();
        captures.push(objects::answered(read, family, server, answers.collect(), sources).await);
    }
    captures
}

pub(in crate::telemetry) async fn native_failures(read: &CaptureRead) -> Vec<Captured> {
    use crate::native_failures::tests::{database_replies, instance_replies};
    let script = if read.id == "mssql.native-failures" {
        ("a server", crate::jobs::tests::fixtures::request().0, instance_replies())
    } else {
        ("Azure SQL Database", CollectionSubject::Database, database_replies())
    };
    let mut captures = servers(read, NativeFailuresRequest, vec![script], |_| Vec::new()).await;
    for capture in &mut captures {
        capture.sources = given_by_core(read);
    }
    captures
}

pub(in crate::telemetry) async fn replication(read: &CaptureRead) -> Vec<Captured> {
    use crate::telemetry::replication::tests::{approved, azure_replies, older_replies, replies};
    let sources = |frame: &Frame<ReplicationRequest>| frame.sources.iter().map(|row| row.source.clone()).collect();
    let database = CollectionSubject::Database;
    // The number of an Azure database is part of what it is sent, and the row declares it for the first one.
    let mut azure = azure_replies();
    for row in azure.iter_mut().flatten().flatten() {
        let numbers = ["selected_database_id", "catalog_database_id", "database_id"];
        let numbers = numbers.into_iter().filter(|name| row.str(name).is_some()).map(|name| (name, Val::Int(1)));
        *row = replace(row, &numbers.collect::<Vec<_>>());
    }
    let scripts = vec![
        ("a server", database.clone(), replies(3)),
        ("a server without the newer columns", database.clone(), older_replies()),
        ("a managed instance", database.clone(), replies(8)),
        ("Azure SQL Database", database.clone(), azure),
    ];
    let mut captures = servers(read, ReplicationRequest, scripts, sources).await;
    let approved = ("an approved server".to_owned(), approved().await);
    captures.push(capture_from(read, ReplicationRequest, &database, approved, sources).await);
    captures
}
