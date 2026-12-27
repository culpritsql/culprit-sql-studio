use super::*;
use culprit_pgwire::scripted_server::{Reply, Server};
use culprit_protocol::connection::ConnectionSpec;

/// The collector asks for the instance before it opens a capture, so only the error can say where that read stopped.
#[tokio::test]
async fn an_instance_that_isnt_found_names_the_statement_that_failed() {
    let server = Server::start(|sql| match sql {
        sql if sql.contains("version() AS build") => Reply::Refuse("42501"),
        _ => Reply::Empty,
    })
    .await;
    let spec = ConnectionSpec {
        engine: Some(culprit_postgres_portable::ID),
        host: "127.0.0.1".into(),
        port: Some(server.port),
        user: Some("monitor".into()),
        options: [("sslmode".into(), "prefer".into())].into(),
        ..Default::default()
    };
    let provider = PostgresProvider::new_in(&spec, crate::fixture_owner(), None).unwrap();
    let error = provider.discover_instance(&CollectionBudget::default()).await.err().unwrap();
    let read = error.diagnostic().unwrap().stopped_read.as_ref().unwrap();
    assert!(read.statement.is_some() && read.stop_confirmed);
    assert_eq!(read.limit, None, "the server refused it");
}
