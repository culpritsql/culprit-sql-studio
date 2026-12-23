//! Run every declared recipe against a scripted server and compare what it sent with what its row says.
use super::*;
use crate::{
    activity::{fixture_metadata::waiter_row, tests::details},
    capture_budgets::bounded,
    local_source,
    resources::test_support::FakeRead,
};
use culprit_model::SharedResourceIdentity;
use culprit_mssql_knowledge::{
    activity::reads::held::telemetry::{
        pages::{HolderRequest, WriterRequest},
        resources::{GrantRequest, TaskSpaceRequest},
    },
    capture_recipes::{self, DECLARED, GuardedRead},
    request_work::compiler::{CompilerLookup, CompilerRead, reads::fixture as gateways},
};
use culprit_protocol::{SourcePartition, recipes::RecipeSubject, request_work::RequestOrigin};
use futures_util::FutureExt;
use server::{Answer, HOST, PORT, ScriptedSession, Server};
use std::panic::AssertUnwindSafe;

mod compiler_admission;
mod page_waits;
mod request_memory;
mod server;
mod task_space;
mod worker_starvation;

struct Captured {
    statements: Vec<String>,
    sources: Vec<String>,
}

/// Observe, confirm and close as a capture does, within the budget that the row allows.
async fn capture<D: HeldRequest>(
    read: &CaptureRead,
    request: D,
    mut session: ScriptedSession,
    sources: impl Fn(&D::Frame) -> Vec<String>,
) -> Captured {
    let budget = crate::capture_budgets::after_setup(budget(read)).unwrap();
    session.query_limit = budget.max_queries;
    let options = ReadOptions { budget, identity: IdentityDetail::Endpoint };
    let mut capture = HeldCapture::new(ActivityReader::new(session, options, HOST.into(), PORT), request);
    let frame = capture.observe().await.unwrap();
    assert!(capture.verify().await.unwrap());
    assert_eq!(capture.close().await, SourceShutdown::Quiescent);
    Captured { statements: capture.session().sent.clone(), sources: sources(&frame) }
}

fn budget(read: &CaptureRead) -> CollectionBudget {
    crate::capture_budgets::bind(read.limit, &CollectionBudget::default())
}

fn row(id: &str) -> &'static CaptureRead {
    DECLARED.iter().find(|read| read.id == id).unwrap()
}

/// Open a recipe as the installed provider does, on a pool that has no server.
fn opened<D: HeldRequest + 'static>(id: &str, request: D, requested: &CollectionBudget) -> Result<DeclaredCapture<D>> {
    let pool = Arc::new(Pool::new(tiberius::Config::new(), None));
    open_declared(pool, row(id), request, requested, HOST.into(), PORT, None)
}

async fn owner(server: Server) -> local_source::Context {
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
            statement_identity: original.statement_identity.as_ref().unwrap(),
        }
        .into_owned(),
        epoch: read.partition.native_epoch().unwrap().to_owned(),
        query_hash: original.query_hash.clone(),
        shared: if shared { Some(instance(server).await) } else { None },
    }
}

/// Each native request has its script here, so a recipe with a new one doesn't compile without it.
async fn run(read: &CaptureRead, server: Server) -> Vec<Captured> {
    let shared = matches!(read.subjects, [RecipeSubject::Shared(_)]);
    match read.reader {
        capture_recipes::Reader::CompilerAdmission => {
            let answers: Vec<Answer> = vec![
                (&["sys.dm_exec_query_optimizer_memory_gateways"], vec![gateways::row()]),
                (&["sys.dm_exec_sql_text("], vec![details(42, "SELECT * FROM dbo.orders WHERE id=42")]),
                (&["sys.dm_exec_requests"], vec![server.reports(&waiter_row())]),
            ];
            let lookup = compiler_lookup(server, shared).await;
            let sources = |frame: &CompilerRead| vec![frame.coverage().unwrap().source];
            vec![capture(read, lookup, server.answering(answers), sources).await]
        }
        capture_recipes::Reader::PageHolders => vec![page_waits::script::page_holders(read, server).await],
        capture_recipes::Reader::PagePopulation => page_waits::script::population(read, server).await,
        capture_recipes::Reader::PageWriters => vec![page_waits::script::page_writers(read, server).await],
        capture_recipes::Reader::RequestMemory => request_memory::script(read, server).await,
        capture_recipes::Reader::TaskSpace => vec![task_space::script(read, server).await],
        capture_recipes::Reader::WorkerStarvation => worker_starvation::script(read, server).await,
    }
}

#[tokio::test]
async fn a_declared_recipe_sends_and_reports_only_what_its_row_says() {
    let mut wrong = Vec::new();
    for read in DECLARED {
        let declared = GuardedRead::Declared(&read.sql).templates(&budget(read)).unwrap();
        let mut sent = Vec::new();
        for &server in Server::admitted_by(read.sql.admission) {
            // The panic's own message says what the script lacks.
            let Ok(captures) = AssertUnwindSafe(run(read, server)).catch_unwind().await else {
                wrong.push(format!("{} can't be read from {server:?}", read.id));
                continue;
            };
            for captured in captures {
                if captured.sources != read.sources {
                    wrong.push(format!("{} reports {:?} of {server:?}", read.id, captured.sources));
                }
                for statement in captured.statements {
                    if !declared.contains(&statement) && !sent.contains(&statement) {
                        wrong.push(format!("{} sent {server:?} a statement it doesn't declare:\n{statement}", read.id));
                    }
                    sent.push(statement);
                }
            }
        }
        for statement in declared.iter().filter(|statement| !sent.contains(statement)) {
            wrong.push(format!("{} declares a statement that no server it admits is sent:\n{statement}", read.id));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}
