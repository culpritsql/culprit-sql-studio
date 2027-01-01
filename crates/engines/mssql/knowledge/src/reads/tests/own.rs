//! Plays the reads that have a capture of their own. Whoever changes the server while one of them is going gets no rows that
//! somebody could take for the first server's.
use super::*;
use crate::{
    agent_jobs::reads::inventory::AgentJobsRequest,
    backup_history::reads::BackupHistory,
    capture_recipes::Reader,
    catalog::reads::settings::capture::SettingsRequest,
    local_point::LocalPoint,
    native_failures::reads::NativeFailuresRequest,
    operations::{
        change_capture::MssqlChangeCaptureFamily,
        reads::{cleanup::CleanupRequest, current::OperationalRequest},
    },
    query_store::snapshot::QueryPlanPoint,
    replication::reads::capture::ReplicationRequest,
    resources::{
        processor_capture::ProcessorRead,
        reads::{counters::WaitCounterRequest, history::pool::settings::capture::PoolSettingsRequest},
    },
    row::Val,
    test_support::{
        played::{Says, Session, counts, opening_of, take},
        recorded::{OnlyRead, Recorded},
    },
};

/// What a server says that isn't the first one. SQL Server began to run at another time, and Azure has another copy of the
/// database.
pub(super) fn as_another(edition: i64) -> (&'static str, Val) {
    match edition {
        5 => ("physical_incarnation", Val::Text("30000000-0000-0000-0000-000000000003".into())),
        _ => ("started_at_ticks", Val::Int(1)),
    }
}

async fn only_one_server_answers<Request: FrozenRequest>(read: &CaptureRead, request: impl Fn() -> Request) {
    for server in &Recorded::of(read) {
        let on = format!("{} on {:?}", read.id, server.product);
        let ask = async |io: &mut Session<'_>| take(request(), opening_of(read.limit, server), io).await;

        let mut io = Session::new(server);
        let taken = ask(&mut io).await.unwrap_or_else(|error| panic!("{on}: {error:?}"));
        assert!(matches!(taken.confirmed, Ok(true)), "{on}: {:?}", taken.confirmed);

        let (column, value) = as_another(server.product.edition());
        let all = 0..io.sent();
        // The first statement that says who answers. Whoever says another name from there on is one other server.
        let mut first = None;
        for statement in all.clone() {
            let mut io = Session::saying(server, [Says(statement..statement + 1, column, value.clone())]);
            drop(ask(&mut io).await);
            if io.said {
                first = Some(statement);
                break;
            }
        }
        let mut changed = 0;
        for from in first.unwrap_or(all.end) + 1..all.end {
            let mut io = Session::saying(server, [Says(from..usize::MAX, column, value.clone())]);
            let taken = ask(&mut io).await;
            assert!(!io.said || !counts(&taken), "{on} is another server from statement {from}");
            changed += u32::from(io.said);
        }
        assert!(changed > 0, "{on} never asks again who answers");
    }
}

/// A new reader has to be decided here.
#[tokio::test]
async fn a_capture_of_its_own_counts_only_if_the_same_server_answered_to_its_end() {
    let mut played = 0;
    for read in RECIPES {
        played += 1;
        match read.reader() {
            Reader::AgentJobs => only_one_server_answers(read, || AgentJobsRequest).await,
            Reader::BackupHistory => only_one_server_answers(read, || BackupHistory).await,
            Reader::ChangeCapture => {
                let is_feed = read.id == "mssql.change-feed";
                let family = if is_feed { MssqlChangeCaptureFamily::ChangeFeed } else { MssqlChangeCaptureFamily::Cdc };
                only_one_server_answers(read, || family).await;
            }
            Reader::Cleanup => only_one_server_answers(read, || CleanupRequest).await,
            Reader::Counters => only_one_server_answers(read, || WaitCounterRequest).await,
            Reader::LocalPoint => {
                let is_pages = read.id == "mssql.suspect-pages";
                let point = if is_pages { LocalPoint::SuspectPages } else { LocalPoint::DatabasePerformanceCounters };
                only_one_server_answers(read, || point).await;
            }
            Reader::NativeFailures => only_one_server_answers(read, || NativeFailuresRequest).await,
            Reader::Operational => only_one_server_answers(read, || OperationalRequest).await,
            Reader::PoolSettings => only_one_server_answers(read, || PoolSettingsRequest).await,
            Reader::Processors => {
                let is_nodes = read.id == "mssql.numa-nodes";
                let point = if is_nodes { ProcessorRead::NumaNodes } else { ProcessorRead::ProcessCpu };
                only_one_server_answers(read, || point).await;
            }
            Reader::QueryPlan => {
                let is_tuning = read.id == "mssql.tuning";
                let point = if is_tuning { QueryPlanPoint::Tuning } else { QueryPlanPoint::CacheSummary };
                only_one_server_answers(read, || point).await;
            }
            Reader::Replication => only_one_server_answers(read, || ReplicationRequest).await,
            Reader::Settings => only_one_server_answers(read, || SettingsRequest).await,
            // The reads of the table are played beside this, and the others need a question or read page by page. Their own
            // tests play them.
            Reader::Declared(_)
            | Reader::Logical(_)
            | Reader::Cache(_)
            | Reader::Blocking
            | Reader::BlockingStatements
            | Reader::CacheEntryMemory
            | Reader::Census
            | Reader::CompilerAdmission
            | Reader::CurrentExecutionProfile
            | Reader::CurrentRequestWork
            | Reader::Deadlocks
            | Reader::ManagedInstanceHistory
            | Reader::PageHolders
            | Reader::PagePopulation
            | Reader::PageWriters
            | Reader::QueryHistory
            | Reader::ReadableSecondaryRecovery
            | Reader::RequestMemory
            | Reader::ResourceHistory
            | Reader::TaskSpace
            | Reader::WorkerStarvation => played -= 1,
        }
    }
    assert!(played > 15, "{played}");
}

/// A copy can have another share of its pool than the primary. After a lost connection another copy can answer, and its
/// limits would stand under the name of the first one.
#[tokio::test]
async fn the_settings_of_a_pool_come_from_one_connection_to_a_copy() {
    let read = RECIPES.iter().find(|read| matches!(read.reader(), Reader::PoolSettings)).unwrap();
    let mut lost = 0;
    for server in Recorded::of(read).iter().map(|server| server.read_only(OnlyRead::IsACopy)) {
        let ask = async |io: &mut Session<'_>| take(PoolSettingsRequest, opening_of(read.limit, &server), io).await;
        let mut io = Session::new(&server);
        assert!(counts(&ask(&mut io).await), "{:?}", server.product);
        for lost_after in 1..io.sent() {
            let taken = ask(&mut Session { lost_after, ..Session::new(&server) }).await;
            assert!(!counts(&taken), "{:?} lost its connection after statement {lost_after}", server.product);
            lost += 1;
        }
    }
    assert!(lost > 0);
}
