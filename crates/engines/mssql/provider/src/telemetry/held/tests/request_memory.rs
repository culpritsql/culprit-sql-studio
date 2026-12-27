use super::*;
use crate::resources::test_support::{FakeRead, replace};
use crate::value::{Rec, Val};
use culprit_mssql_knowledge::activity::reads::held::fixture::details;
use culprit_mssql_knowledge::activity::reads::held::memory::fixture::columns;
use culprit_mssql_knowledge::{
    capture_recipes::Selects,
    request_work::memory::capture::{GrantLookup, GrantParticipants, GrantRead, fixture::listed},
};
use culprit_protocol::{CollectionStop, LocalResourceReadScope};

mod focused;
mod output;
mod population;
mod profile;

type GrantReader<R> = Reader<R, GrantRequest>;

fn from_reader<R: NativeRead>(reader: ActivityReader<R>, lookup: Option<GrantLookup>) -> GrantReader<R> {
    Reader::new(reader, GrantRequest(lookup))
}

fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    bounded("mssql.current-request-memory", requested)
}

/// The request that an earlier capture of all grants kept.
fn lookup(captured: &GrantRead, with_execution: bool) -> GrantLookup {
    let original = captured.grants[0].request.as_ref().unwrap();
    let origin = RequestOrigin {
        target: &captured.context.target,
        partition: &captured.context.partition,
        database_writable: captured.context.database_writable,
        observed_at: &captured.context.observed_until,
        actor: &original.key,
        statement_identity: original.statement_identity.as_ref(),
        code: original.code.as_ref().map(|code| &code.identity),
    }
    .into_owned();
    let execution = with_execution.then(|| LocalResourceReadScope::from_context(&captured.context).unwrap());
    GrantLookup { origin, epoch: captured.context.partition.native_epoch().unwrap().to_owned(), execution, ran: None }
}

/// The columns each server has, or lets this login see.
fn inventories(server: Server) -> Vec<(Server, Vec<Rec>)> {
    let without = |columns: Vec<Rec>, part: &str| -> Vec<Rec> {
        columns.into_iter().filter(|column| !column.string("name").contains(part)).collect()
    };
    let database = without(columns(), "resource.");
    if matches!(server, Server::AzureDatabase(_)) {
        return vec![(server, database)];
    }
    let oldest = without(columns(), "worker_count");
    vec![
        (Server::Boxed(12), without(oldest.clone(), "resource.")),
        (Server::Boxed(12), oldest),
        (server, database),
        (server, columns()),
        (
            Server::Boxed(17),
            culprit_mssql_knowledge::activity::reads::held::memory::workload_group::fixture::columns(false),
        ),
        (
            Server::Boxed(17),
            culprit_mssql_knowledge::activity::reads::held::memory::workload_group::fixture::columns(true),
        ),
    ]
}

pub(super) async fn script(read: &CaptureRead, server: Server) -> Vec<Captured> {
    let waiting = [("wait_type", Val::Text("RESOURCE_SEMAPHORE".into())), ("blocking_session_id", Val::Int(0))];
    let grant =
        replace(&culprit_mssql_knowledge::activity::reads::held::memory::workload_group::fixture::row(), &waiting);
    let sources = |frame: &GrantRead| vec![frame.coverage().unwrap().source];
    // The second one is more than the read describes, so it asks who is in the queue and then only about some of them.
    let queues = [1, budget(read).max_snapshot_rows as usize + 1];
    let mut captures = Vec::new();
    for (server, columns) in inventories(server) {
        let session = |requests: usize| {
            server.answering(vec![
                (&["sys.dm_exec_sql_text("], vec![details(0, "SELECT * FROM dbo.orders WHERE id=42")]),
                (&["CHARINDEX(CONCAT(',',mg.session_id"], vec![server.reports(&grant)]),
                (&["mg.resource_semaphore_id AS semaphore_id"], vec![listed(42, None, true)]),
                (&["FROM sys.dm_exec_query_memory_grants"], vec![server.reports(&grant); requests]),
                (&["sys.dm_exec_query_memory_grants"], columns.clone()),
            ])
        };
        for requests in queues {
            let request = match read.selects {
                Selects::Focused(_) => {
                    let options =
                        ReadOptions { budget: CollectionBudget::default(), identity: IdentityDetail::Endpoint };
                    let reader = ActivityReader::new(session(1), options, HOST.into(), PORT);
                    let mut earlier = HeldCapture::new(reader, GrantRequest(None));
                    let captured = earlier.observe().await.unwrap();
                    assert_eq!(earlier.close().await, SourceShutdown::Quiescent);
                    GrantRequest(Some(lookup(&captured, false)))
                }
                _ => GrantRequest(None),
            };
            captures.push(capture(read, request, session(requests), sources).await);
        }
    }
    captures
}
