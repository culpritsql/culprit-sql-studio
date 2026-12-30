//! Native cost measurement owns its original reader and shutdown pins.
mod measurement;
use super::declared::logical_answers;
use super::*;
use crate::telemetry::held::tests::{
    owner,
    server::{HOST, PORT, Server},
};
use culprit_mssql_knowledge::{
    activity::reads::page_server_reads::Availability, query_store::identity::query_id_generation,
    source_read::logical::RecordedQuery,
};
use culprit_protocol::{LocalResourceReadScope, SnapshotScope};

/// Query Store wants the right to see the state of the database. VIEW DEFINITION shows the names of objects, and no column of
/// this answer has one.
#[tokio::test]
async fn a_login_that_sees_no_definitions_gets_the_compiles_of_query_store() {
    const READ: LogicalRead = LogicalRead::QueryCompilation;
    let hidden = [("observed_at", Val::Text("2020-01-01T06:02:00Z".into())), ("metadata_visibility", Val::Int(0))];
    for server in [Server::AzureDatabase(Availability::NotApplicable), Server::Boxed(16)] {
        let context = owner(server).await;
        let owner = LocalResourceReadScope::from_context(&context.completed(&context).unwrap()).unwrap();
        let failed = RecordedQuery { id: "3".into(), query_ids: query_id_generation(&context).unwrap() };
        let after_a_failure = LogicalFocus { owner: owner.clone(), query: Some(failed) };
        let after_a_compile_wait = LogicalFocus { owner, query: None };
        for focus in [None, Some(after_a_compile_wait), Some(after_a_failure)] {
            let mut answers = vec![(&["AS metadata_visibility"][..], vec![Rec::of(&hidden)])];
            answers.extend(logical_answers(server, READ, 1));
            let budget = CollectionBudget::default();
            let mut reader = LogicalReader::new(
                server.answering(answers),
                READ,
                &budget,
                focus,
                HOST.into(),
                PORT,
                SnapshotPurpose::Dataset,
            );
            reader.describe().await.unwrap();
            reader.begin().await.unwrap();
            assert_eq!(reader.next_batch().await.unwrap().rows.len(), 1);
            let scopes = reader.recheck().await.unwrap().scopes;
            let [SnapshotScope::Available { complete: true, failure: None, .. }] = scopes.as_slice() else {
                panic!("the whole answer, and no right is missing")
            };
        }
    }
}
