//! What a server answers about one selected table or index, or about its change capture.
use super::*;
use crate::resources::test_support::replace;
use crate::telemetry::held::tests::server::{Answer, HOST, PORT, Server};
use crate::value::{Rec, Val};
use culprit_mssql_knowledge::plan_cache::reads::cache_entry_memory::fixture::AT;
use culprit_mssql_knowledge::query_store::reads::history::fixture::opening;
use culprit_mssql_knowledge::query_store::reads::history::state_fixture::pressure;
use culprit_mssql_knowledge::resources::reads::history::fixture::instance_pressure_row;
use culprit_mssql_knowledge::{
    activity::reads::page_server_reads::Availability,
    catalog::reads::table_memory::capture::TableMemoryRequest,
    columnstore_rowgroups::{ROWGROUPS, TARGET},
    session::CLOCK,
};

pub(super) const AZURE: Server = Server::AzureDatabase(Availability::NotApplicable);

/// The first proof and the last one have the same time, so everything between them has it too.
pub(super) fn at_the_proof(row: &Rec) -> Vec<Rec> {
    vec![replace(row, &[("observed_at", Val::Text(AT.into()))])]
}

pub(super) async fn answered<D: FrozenRequest>(
    read: &CaptureRead,
    request: D,
    server: Server,
    mut answers: Vec<Answer>,
    sources: impl Fn(&Frame<D>) -> Vec<String>,
) -> Captured {
    let clock = Rec::of(&[("observed_at", Val::Null), ("metadata_visibility", Val::Int(1))]);
    answers.extend([
        (&["sys.dm_db_resource_stats"] as &[_], vec![pressure(false)]),
        (&["sys.dm_os_process_memory"], at_the_proof(&instance_pressure_row())),
        (&[CLOCK], at_the_proof(&clock)),
    ]);
    let mut session = server.answering(answers);
    let budget = crate::capture_budgets::bounded(read.id, &Default::default());
    let opening = Opening { host: HOST.into(), port: PORT, ..opening(CollectionSubject::Database, budget) };
    let mut capture = request.capture(opening).unwrap();
    let frame = capture.observe(&mut session).await.unwrap();
    assert!(capture.verify(&mut session).await.unwrap());
    Captured { server: format!("{server:?}"), statements: session.sent, sources: sources(&frame) }
}

pub(in crate::telemetry) async fn columnstore(read: &CaptureRead) -> Vec<Captured> {
    use culprit_mssql_knowledge::columnstore_rowgroups::fixture::{row, selection, target_row};
    let mut captures = Vec::new();
    for server in [Server::Boxed(16), AZURE] {
        let answers: Vec<Answer> = vec![(&[ROWGROUPS], at_the_proof(&row())), (&[TARGET], at_the_proof(&target_row()))];
        captures.push(answered(read, selection(), server, answers, |_| given_by_core(read)).await);
    }
    captures
}

pub(in crate::telemetry) async fn full_text(read: &CaptureRead) -> Vec<Captured> {
    use culprit_mssql_knowledge::catalog::reads::full_text_populations::fixture::{row, selection};
    let mut captures = Vec::new();
    // SQL Server 2022 has a narrower permission for the state.
    for server in [Server::Boxed(15), Server::Boxed(16), AZURE] {
        let answers: Vec<Answer> = vec![(&["sys.fulltext_indexes"], at_the_proof(&row()))];
        captures.push(answered(read, selection(), server, answers, |_| given_by_core(read)).await);
    }
    captures
}

pub(in crate::telemetry) async fn table_memory(read: &CaptureRead) -> Vec<Captured> {
    use culprit_mssql_knowledge::catalog::reads::table_memory::fixture::{selection, target_row};
    let mut captures = Vec::new();
    // A managed instance reports an older version, and with it comes the older permission for the state.
    for server in [Server::ManagedInstance(12), Server::Boxed(16), AZURE] {
        let answers: Vec<Answer> = vec![(&["is_memory_optimized"], at_the_proof(&target_row()))];
        captures.push(answered(read, TableMemoryRequest(selection()), server, answers, |_| given_by_core(read)).await);
    }
    captures
}
