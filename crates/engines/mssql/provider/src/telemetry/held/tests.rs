//! Run every declared recipe against a scripted server and compare what it sent with what its row says.
use super::*;
use crate::capture_budgets::bounded;
use crate::local_source;
use crate::resources::test_support::FakeRead;
use crate::telemetry::frozen::tests as frozen;
use crate::telemetry::history_tests::declared as history;
use crate::telemetry::resources::declared as resources;
use crate::telemetry::streamed::tests::declared as streamed;
use culprit_model::SharedResourceIdentity;
use culprit_mssql_knowledge::activity::reads::held::fixture::{details, waiter_row};
use culprit_mssql_knowledge::{
    activity::reads::{
        held::telemetry::{
            pages::{HolderRequest, WriterRequest},
            resources::{GrantRequest, TaskSpaceRequest},
        },
        optional_parts::{OptionalPart, RefusedParts},
    },
    capture_recipes::{self, DECLARED},
    request_work::compiler::{CompilerLookup, CompilerRead, reads::fixture as gateways},
};
use culprit_protocol::{SourcePartition, recipes::RecipeSubject, request_work::RequestOrigin};
use futures_util::FutureExt;
use server::{Answer, HOST, PORT, ScriptedSession, Server};
use std::panic::AssertUnwindSafe;

mod blocking;
mod census;
mod compiler_admission;
mod current_execution_profile;
mod current_request_work;
mod full_log;
mod page_waits;
mod readable_secondary_recovery;
mod request_memory;
pub(in crate::telemetry) mod server;
mod task_space;
mod worker_starvation;

/// What a server can refuse of the statement that lists the sessions: nothing, one part, or both.
const REFUSED: [&[OptionalPart]; 4] = [
    &[],
    &[OptionalPart::MemoryHint],
    &[OptionalPart::Transactions],
    &[OptionalPart::MemoryHint, OptionalPart::Transactions],
];

pub(in crate::telemetry) struct Captured {
    /// The server that the script plays.
    pub(in crate::telemetry) server: String,
    pub(in crate::telemetry) statements: Vec<String>,
    pub(in crate::telemetry) sources: Vec<String>,
}

/// Observe, confirm and close as a capture does, within the budget that the row allows.
async fn capture<D: HeldRequest>(
    read: &CaptureRead,
    request: D,
    session: ScriptedSession,
    sources: impl Fn(&D::Frame) -> Vec<String>,
) -> Captured {
    capture_sharing(&Arc::default(), read, request, session, sources).await
}

/// One of several captures over the same connection.
async fn capture_sharing<D: HeldRequest>(
    refused: &Arc<RefusedParts>,
    read: &CaptureRead,
    request: D,
    mut session: ScriptedSession,
    sources: impl Fn(&D::Frame) -> Vec<String>,
) -> Captured {
    let budget = crate::capture_budgets::after_setup(budget(read)).unwrap();
    session.query_limit = budget.max_queries;
    let options = ReadOptions { budget, identity: IdentityDetail::Endpoint };
    let reader = ActivityReader::new(session, options, HOST.into(), PORT).sharing(refused.clone());
    let mut capture = HeldCapture::new(reader, request);
    let frame = capture.observe().await.unwrap();
    assert!(capture.verify().await.unwrap());
    assert_eq!(capture.close().await, SourceShutdown::Quiescent);
    let session = capture.session();
    Captured { server: format!("{:?}", session.server), statements: session.sent.clone(), sources: sources(&frame) }
}

pub(in crate::telemetry) fn budget(read: &CaptureRead) -> CollectionBudget {
    crate::capture_budgets::bind(read.limit, &CollectionBudget::default())
}

pub(in crate::telemetry) fn row(id: &str) -> &'static CaptureRead {
    DECLARED.iter().find(|read| read.id == id).unwrap()
}

/// Open a recipe as the installed provider does, on a pool that has no server.
fn opened<D: HeldRequest + 'static>(id: &str, request: D, requested: &CollectionBudget) -> Result<DeclaredCapture<D>> {
    let pool = Arc::new(Pool::new(tiberius::Config::new(), None));
    open_declared(pool, row(id), request, requested, HOST.into(), PORT, None)
}

pub(in crate::telemetry) async fn owner(server: Server) -> local_source::Context {
    local_source::Context::read(&mut server.answering(Vec::new()), HOST, PORT).await.unwrap()
}

async fn instance(server: Server) -> (SharedResourceIdentity, SourcePartition) {
    let instance = owner(server).await.instance.unwrap();
    let epoch = Some(instance.capture_epoch().unwrap());
    (instance.identity.clone(), SourcePartition::InstanceLocal { member: Some(instance.identity), epoch })
}

async fn compiler_lookup(server: Server, shared: bool) -> CompilerLookup {
    let owner = owner(server).await;
    let read = owner.completed(&owner).unwrap();
    let original = crate::activity::rows::record(&server.reports(&waiter_row())).unwrap().unwrap().facts;
    CompilerLookup {
        origin: RequestOrigin {
            target: &read.target,
            partition: &read.partition,
            database_writable: read.database_writable,
            observed_at: &read.observed_from,
            actor: &original.key,
            statement_identity: original.statement_identity.as_ref(),
            code: original.code.as_ref().map(|code| &code.identity),
        }
        .into_owned(),
        epoch: read.partition.native_epoch().unwrap().to_owned(),
        query_hash: original.query_hash.clone(),
        shared: if shared { Some(instance(server).await) } else { None },
        ran: None,
    }
}

/// Run a held read's script on every server that the row admits.
async fn held(read: &CaptureRead, script: impl AsyncFn(Server) -> Vec<Captured>) -> Vec<Captured> {
    let mut captured = Vec::new();
    for &server in Server::admitted_by(read.sql.admission) {
        captured.extend(script(server).await);
    }
    captured
}

/// The oldest version gets a statement of its own from the poll.
async fn held_since_2012(read: &CaptureRead, script: impl AsyncFn(Server) -> Vec<Captured>) -> Vec<Captured> {
    let mut captured = held(read, &script).await;
    captured.extend(script(Server::Boxed(11)).await);
    captured
}

/// Each native request has its script here, so a recipe with a new one doesn't compile without it.
async fn run(read: &CaptureRead) -> Vec<Captured> {
    use capture_recipes::Reader;
    let shared = matches!(read.subjects, [RecipeSubject::Shared(_)]);
    match read.reader() {
        Reader::AgentJobs => frozen::agent_jobs(read).await,
        Reader::BackupHistory => frozen::backup_history(read).await,
        Reader::ChangeCapture => frozen::change_capture(read).await,
        Reader::NativeFailures => frozen::native_failures(read).await,
        Reader::Replication => frozen::replication(read).await,
        Reader::CacheEntryMemory => frozen::cache_entry::script(read).await,
        Reader::ColumnstoreRowgroups => frozen::objects::columnstore(read).await,
        Reader::FullTextPopulations => frozen::objects::full_text(read).await,
        Reader::TableMemory => frozen::objects::table_memory(read).await,
        Reader::Blocking => {
            held(read, async |server| {
                let mut captured = Vec::new();
                for lacks in REFUSED {
                    captured.push(blocking::script(read, server, lacks).await);
                }
                captured
            })
            .await
        }
        Reader::Census => {
            held_since_2012(read, async |server| {
                let mut captured = Vec::new();
                for lacks in REFUSED {
                    captured.push(census::script(read, server, shared, lacks, &Arc::default()).await);
                }
                captured
            })
            .await
        }
        Reader::Cleanup => frozen::cleanup(read).await,
        Reader::Deadlocks => history::deadlocks(read, shared).await,
        Reader::ManagedInstanceHistory => resources::managed_instance(read).await,
        Reader::QueryHistory => history::query_store(read).await,
        Reader::ResourceHistory => resources::resources(read, shared).await,
        Reader::Cache(kind) => streamed::cache(read, kind).await,
        Reader::Catalog(kind) => streamed::catalog(read, kind).await,
        Reader::Logical(kind) => streamed::logical(read, kind).await,
        Reader::CompilerAdmission => {
            held(read, async |server| {
                let answers: Vec<Answer> = vec![
                    (&["sys.dm_exec_query_optimizer_memory_gateways"], vec![gateways::row()]),
                    (&["sys.dm_exec_sql_text("], vec![details(0, "SELECT * FROM dbo.orders WHERE id=42")]),
                    (&["sys.dm_exec_requests"], vec![server.reports(&waiter_row())]),
                ];
                let lookup = compiler_lookup(server, shared).await;
                let sources = |frame: &CompilerRead| vec![frame.coverage().unwrap().source];
                vec![capture(read, lookup, server.answering(answers), sources).await]
            })
            .await
        }
        Reader::Counters => frozen::counters(read).await,
        Reader::CurrentExecutionProfile => {
            held(read, async |server| vec![current_execution_profile::script(read, server).await]).await
        }
        Reader::CurrentRequestWork => {
            held(read, async |server| vec![current_request_work::script(read, server).await]).await
        }
        Reader::LocalPoint => frozen::local_point(read).await,
        Reader::MissingIndexes => frozen::missing_indexes(read).await,
        Reader::Operational => frozen::operational::operational(read).await,
        Reader::PageHolders => {
            held(read, async |server| vec![page_waits::script::page_holders(read, server).await]).await
        }
        Reader::PagePopulation => held(read, async |server| page_waits::script::population(read, server).await).await,
        Reader::PageWriters => {
            held(read, async |server| vec![page_waits::script::page_writers(read, server).await]).await
        }
        Reader::PoolSettings => frozen::pool_settings(read).await,
        Reader::Processors => frozen::processors(read).await,
        Reader::QueryPlan => frozen::query_plan(read).await,
        Reader::ReadableSecondaryRecovery => vec![readable_secondary_recovery::script(read).await],
        Reader::RequestMemory => held(read, async |server| request_memory::script(read, server).await).await,
        Reader::Settings => frozen::settings(read).await,
        Reader::TaskSpace => held(read, async |server| vec![task_space::script(read, server).await]).await,
        Reader::WorkerStarvation => held(read, async |server| worker_starvation::script(read, server).await).await,
    }
}

/// A capture reports its sources in the order that it reads them, which the row doesn't have to follow.
fn same_sources(reported: &[String], declared: &[&str]) -> bool {
    let mut reported = reported.iter().map(String::as_str).collect::<Vec<_>>();
    let mut declared = declared.to_vec();
    reported.sort_unstable();
    declared.sort_unstable();
    reported == declared
}

/// A replication frame names only the sources of its own platform, so its servers report them together.
const REPORTS_BY_PLATFORM: &str = "mssql.replication";

#[tokio::test]
async fn a_declared_recipe_sends_and_reports_only_what_its_row_says() {
    let mut wrong = Vec::new();
    for read in DECLARED {
        let declared = read.sql.templates(&budget(read)).unwrap();
        let mut sent = Vec::new();
        // The panic's own message says what the script lacks.
        let Ok(captures) = AssertUnwindSafe(run(read)).catch_unwind().await else {
            wrong.push(format!("{} can't be read", read.id));
            continue;
        };
        if read.id == REPORTS_BY_PLATFORM {
            let mut together = captures.iter().flat_map(|capture| capture.sources.clone()).collect::<Vec<_>>();
            together.sort_unstable();
            together.dedup();
            if !same_sources(&together, read.sources) {
                wrong.push(format!("{} reports {together:?} of all its servers", read.id));
            }
        }
        for Captured { server, statements, sources } in captures {
            if read.id != REPORTS_BY_PLATFORM && !same_sources(&sources, read.sources) {
                wrong.push(format!("{} reports {sources:?} of {server}", read.id));
            }
            for statement in statements {
                if !declared.contains(&statement) && !sent.contains(&statement) {
                    wrong.push(format!("{} sent {server} a statement it doesn't declare:\n{statement}", read.id));
                }
                sent.push(statement);
            }
        }
        for statement in declared.iter().filter(|statement| !sent.contains(statement)) {
            wrong.push(format!("{} declares a statement that no server it admits is sent:\n{statement}", read.id));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}
