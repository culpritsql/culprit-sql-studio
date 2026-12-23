//! Run every declared recipe against a scripted server and compare what it sent with what its row says.
use super::*;
use crate::{
    activity::{fixture_metadata::waiter_row, tests::details},
    local_source,
    resources::test_support::FakeRead,
};
use culprit_mssql_knowledge::{
    capture_recipes::{self, DECLARED, GuardedRead},
    request_work::compiler::{CompilerLookup, reads::fixture as gateways},
};
use culprit_protocol::{SourcePartition, recipes::RecipeSubject, request_work::RequestOrigin};
use server::{Answer, HOST, PORT, ScriptedSession, Server};

mod compiler_admission;
mod server;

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

async fn compiler_lookup(server: Server, shared: bool) -> CompilerLookup {
    let owner = local_source::Context::read(&mut server.answering(Vec::new()), HOST, PORT).await.unwrap();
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
        shared: shared.then(|| {
            let instance = owner.instance.as_ref().unwrap();
            let epoch = Some(instance.capture_epoch().unwrap());
            (
                instance.identity.clone(),
                SourcePartition::InstanceLocal { member: Some(instance.identity.clone()), epoch },
            )
        }),
    }
}

/// Each native request has its script here, so a recipe with a new one doesn't compile without it.
async fn run(read: &CaptureRead, server: Server) -> Captured {
    let shared = matches!(read.subjects, [RecipeSubject::Shared(_)]);
    match read.reader {
        capture_recipes::Reader::CompilerAdmission => {
            let answers: Vec<Answer> = vec![
                (&["sys.dm_exec_query_optimizer_memory_gateways"], vec![gateways::row()]),
                (&["sys.dm_exec_sql_text("], vec![details(42, "SELECT * FROM dbo.orders WHERE id=42")]),
                (&["sys.dm_exec_requests"], vec![server.reports(&waiter_row())]),
            ];
            let lookup = compiler_lookup(server, shared).await;
            capture(read, lookup, server.answering(answers), |frame| vec![frame.coverage().unwrap().source]).await
        }
    }
}

#[tokio::test]
async fn a_declared_recipe_sends_and_reports_only_what_its_row_says() {
    for read in DECLARED {
        let declared = GuardedRead::Declared(&read.sql).templates(&budget(read)).unwrap();
        let mut sent = Vec::new();
        for &server in Server::admitted_by(read.sql.admission) {
            let captured = run(read, server).await;
            assert_eq!(captured.sources, read.sources, "{} on {server:?}", read.id);
            for statement in &captured.statements {
                assert!(
                    declared.contains(statement),
                    "{} sent {server:?} a statement that its row doesn't declare:\n{statement}",
                    read.id
                );
            }
            sent.extend(captured.statements);
        }
        for statement in declared {
            assert!(
                sent.contains(&statement),
                "{} declares a statement that no server it admits is sent:\n{statement}",
                read.id
            );
        }
    }
}
