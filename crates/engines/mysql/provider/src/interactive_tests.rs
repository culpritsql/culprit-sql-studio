//! A statement a person started has finished only when the server says so.
use crate::{
    MysqlProvider,
    scripted_server::{Behavior, STATEMENT, Server},
};
use culprit_model::{Result, error::ErrorCode, interactive::ExplainMode};
use culprit_protocol::{CollectionStop, SourceShutdown, connection::ConnectionSpec};
use std::{sync::Arc, time::Duration};

#[derive(Clone, Copy, Debug)]
enum Call {
    Run,
    Preview,
    Execute,
    Explain(ExplainMode),
}

const CALLS: [Call; 5] = [
    Call::Run,
    Call::Preview,
    Call::Execute,
    Call::Explain(ExplainMode::Estimated),
    Call::Explain(ExplainMode::Analyze),
];

fn provider(server: &Server) -> Arc<MysqlProvider> {
    let spec = ConnectionSpec {
        engine: Some(culprit_mysql_portable::ID),
        host: "127.0.0.1".into(),
        port: Some(server.port),
        user: Some("reader".into()),
        options: [("ssl-mode".to_owned(), "DISABLED".to_owned())].into(),
        ..Default::default()
    };
    Arc::new(MysqlProvider::new(&spec).unwrap())
}

async fn call(provider: &MysqlProvider, call: Call) -> Result<()> {
    let sql = format!("SELECT id FROM {STATEMENT}");
    match call {
        Call::Run => provider.run(&sql, 10).await.map(|result| assert_eq!(result.rows, [["7"]])),
        Call::Preview => provider.preview(&sql, 10).await.map(|result| assert_eq!(result.rows, [["7"]])),
        Call::Execute => provider.execute(&sql, 10).await.map(|result| assert_eq!(result.rows, [["7"]])),
        Call::Explain(mode) => provider.explain(&sql, mode).await.map(|_| ()),
    }
}

#[tokio::test]
async fn an_answered_or_refused_statement_leaves_the_connection_quiet() {
    for kind in CALLS {
        let server = Server::start(Behavior::Answer).await;
        let provider = provider(&server);
        call(&provider, kind).await.unwrap_or_else(|error| panic!("{kind:?}: {error:?}\n{:#?}", server.log()));
        assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent, "{kind:?}");
    }
    for kind in CALLS {
        let server = Server::start(Behavior::Refuse).await;
        let provider = provider(&server);
        assert_eq!(call(&provider, kind).await.unwrap_err().code, ErrorCode::QueryFailed, "{kind:?}");
        assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent, "{kind:?}");
    }
}

#[tokio::test]
async fn a_lost_reply_is_never_taken_for_a_finished_statement() {
    for kind in CALLS {
        let server = Server::start(Behavior::LoseConnection).await;
        let provider = provider(&server);
        let error = call(&provider, kind).await.unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed, "{kind:?}");
        assert_eq!(provider.source_shutdown(), SourceShutdown::Unconfirmed, "{kind:?}");
    }
}

#[tokio::test]
async fn a_recorded_statement_keeps_the_reason_its_plan_was_lost() {
    let recorded = format!("SELECT id FROM {STATEMENT} WHERE id = ?");
    let server = Server::start(Behavior::LoseConnection).await;
    let error = provider(&server).explain_recorded(&recorded).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
    let server = Server::start(Behavior::Answer).await;
    let error = provider(&server).explain_recorded(&recorded).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidInput, "without its values it can't be planned");
}

#[tokio::test]
async fn cancelling_a_statement_stops_it_on_the_server() {
    for kind in CALLS {
        let server = Server::start(Behavior::RunUntilKilled).await;
        let provider = provider(&server);
        let owner = provider.clone();
        let running = tokio::spawn(async move { call(&owner, kind).await });
        server.statement_started().await;
        running.abort();
        assert!(running.await.unwrap_err().is_cancelled());
        assert_eq!(provider.source_shutdown(), SourceShutdown::Unconfirmed, "{kind:?}: nobody waited for the proof");
        tokio::time::timeout(Duration::from_secs(5), server.statement_killed())
            .await
            .unwrap_or_else(|_| panic!("{kind:?} is still running on the server\n{:#?}", server.log()));
    }
}

#[tokio::test]
async fn a_statement_past_its_limit_is_stopped_and_the_connection_stays_usable() {
    for kind in CALLS {
        let server = Server::start(Behavior::RunUntilKilled).await;
        let provider = provider(&server);
        let owner = provider.clone();
        let running = tokio::spawn(async move { call(&owner, kind).await });
        server.statement_started().await;
        // Only the limit passes at once. The cancellation itself runs on the real clock.
        tokio::time::pause();
        tokio::time::advance(culprit_model::limits::QUERY_TIMEOUT + Duration::from_secs(1)).await;
        tokio::time::resume();
        let error = running.await.unwrap().unwrap_err();
        assert_eq!(error.code, ErrorCode::Timeout, "{kind:?}");
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut, "{kind:?}");
        assert!(server.log().iter().any(|sql| sql.contains("KILL QUERY")), "{kind:?}");
        assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent, "{kind:?}");
    }
}

/// The same promises on real servers, in the containers dev/smoke-providers.py owns.
mod live {
    use super::*;
    use crate::{
        connect::{Flavor, Scope},
        rows::tagged,
    };
    use mysql_async::prelude::Queryable;

    fn provider() -> Arc<MysqlProvider> {
        let setting = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("set {name} to a disposable server"));
        let spec = ConnectionSpec {
            engine: Some(culprit_mysql_portable::ID),
            host: "127.0.0.1".into(),
            port: Some(setting("CULPRIT_MYSQL_TEST_PORT").parse().unwrap()),
            user: Some(std::env::var("CULPRIT_MYSQL_TEST_USER").unwrap_or("root".into())),
            password: Some(setting("CULPRIT_MYSQL_TEST_PASSWORD").into()),
            database: Some("culprit_smoke".into()),
            ..Default::default()
        };
        Arc::new(MysqlProvider::new(&spec).unwrap())
    }

    async fn table(provider: &MysqlProvider, name: &str) -> String {
        let table = format!("culprit_{name}_{}", std::process::id());
        provider.execute(&format!("CREATE TABLE {table} (id INT PRIMARY KEY)"), 10).await.unwrap();
        provider.execute(&format!("INSERT INTO {table} VALUES (1), (2)"), 10).await.unwrap();
        table
    }

    async fn running(provider: &MysqlProvider, text: &str) -> u64 {
        let mut observer = provider.connector.connect(Scope::Server).await.unwrap();
        let sql = "SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE ID <> CONNECTION_ID() AND INFO LIKE ?";
        let count = observer.exec_first(tagged(sql), (format!("%{text}%"),)).await.unwrap().unwrap();
        observer.disconnect().await.unwrap();
        count
    }

    async fn until_running(provider: &MysqlProvider, text: &str, expected: u64) {
        let reached = async {
            while running(provider, text).await != expected {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let waited = tokio::time::timeout(Duration::from_secs(4), reached).await;
        waited.unwrap_or_else(|_| panic!("{text}: never saw {expected} running"));
    }

    #[tokio::test]
    #[ignore = "needs a disposable MySQL or MariaDB server"]
    async fn live_statements_answer_and_leave_the_connection_quiet() {
        let provider = provider();
        let table = table(&provider, "answers").await;
        let select = format!("SELECT id FROM {table} ORDER BY id");
        assert_eq!(provider.run(&select, 10).await.unwrap().rows, [[1], [2]]);
        assert_eq!(provider.preview(&select, 10).await.unwrap().rows, [[1], [2]]);
        let truncated = provider.run(&select, 1).await.unwrap();
        assert!(truncated.truncated && truncated.rows.len() == 1);

        provider.explain(&select, ExplainMode::Estimated).await.unwrap();
        match provider.explain(&select, ExplainMode::Analyze).await {
            Ok(_) => assert!(provider.connector.measures_runs()),
            Err(error) => {
                assert_eq!(error.code, ErrorCode::Unsupported);
                assert!(!provider.connector.measures_runs());
            }
        }
        let explain = async |sql: &str| provider.explain(sql, ExplainMode::Estimated).await.map(|_| ());
        let refused = explain("SHOW TABLES").await.unwrap_err();
        assert_eq!(refused.code, ErrorCode::Unsupported);
        let server = if provider.connector.flavor() == Flavor::Mariadb { "MariaDB" } else { "MySQL" };
        assert!(refused.message.contains(server), "{}", refused.message);
        let placeholder = explain(&format!("SELECT id FROM {table} WHERE id = ?")).await.unwrap_err();
        assert_eq!(placeholder.code, ErrorCode::InvalidInput, "{placeholder:?}");
        assert_eq!(explain("SELECT id FROM culprit_missing").await.unwrap_err().code, ErrorCode::QueryFailed);

        let changed = provider.execute(&format!("UPDATE {table} SET id = id + 10"), 10).await.unwrap();
        assert!(changed.messages[0].contains('2'), "{:?}", changed.messages);
        assert_eq!(provider.run(&select, 10).await.unwrap().rows, [[11], [12]], "the change committed");
        provider.execute(&format!("DROP TABLE {table}"), 10).await.unwrap();
        assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent);
    }

    #[tokio::test]
    #[ignore = "needs a disposable MySQL or MariaDB server"]
    async fn live_cancelling_stops_the_statement_and_undoes_its_change() {
        let observer = provider();
        let table = table(&observer, "cancels").await;
        let columns = "information_schema.COLUMNS";
        let read = format!(
            "SELECT COUNT(*) AS cancelled_read_{table} FROM {columns} AS a, {columns} AS b, {columns} AS c
             WHERE a.COLUMN_NAME <> b.COLUMN_NAME AND b.COLUMN_NAME <> c.COLUMN_NAME"
        );
        let change = format!("UPDATE {table} SET id = id + 10 WHERE SLEEP(20) = 0");
        for (sql, writes) in [(read, false), (change, true)] {
            let provider = provider();
            let owner = provider.clone();
            let statement = sql.clone();
            let mut task = tokio::spawn(async move {
                if writes { owner.execute(&statement, 10).await } else { owner.run(&statement, 10).await }
            });
            tokio::select! {
                () = until_running(&observer, &table, 1) => {}
                ended = &mut task => panic!("{sql} ended by itself: {ended:?}"),
            }
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            until_running(&observer, &table, 0).await;
            assert_eq!(provider.source_shutdown(), SourceShutdown::Unconfirmed, "nobody waited for the proof");
        }
        let kept = observer.run(&format!("SELECT id FROM {table} ORDER BY id"), 10).await.unwrap();
        assert_eq!(kept.rows, [[1], [2]], "the cancelled change was rolled back");
        observer.execute(&format!("DROP TABLE {table}"), 10).await.unwrap();
    }
}
