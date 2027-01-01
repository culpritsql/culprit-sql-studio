//! A statement a person started has finished only when the server says so.
use crate::{
    MysqlProvider,
    interruptions::{Behavior, Engine, Event, TABLE, interruptions},
    scripted_server::Server,
};
use culprit_model::{Result, error::ErrorCode, interactive::ExplainMode, statement_end::LeftBehind};
use culprit_protocol::{CollectionStop, SourceShutdown, connection::ConnectionSpec};
use std::{sync::Arc, time::Duration};

#[derive(Clone, Copy, Debug)]
enum Call {
    Run,
    Preview,
    Execute,
    Explain(ExplainMode),
}

struct Scripted {
    provider: Arc<MysqlProvider>,
    server: Server,
}

impl Engine for Scripted {
    type Call = Call;
    const CALLS: &'static [Call] = &[
        Call::Run,
        Call::Preview,
        Call::Execute,
        Call::Explain(ExplainMode::Estimated),
        Call::Explain(ExplainMode::Analyze),
    ];

    fn can_happen(behavior: Behavior, _call: Call) -> bool {
        // An older server can lack these settings, so a refusal is skipped. Culprit's own limit stops the statement.
        behavior != Behavior::RefuseLimits
    }

    fn leaves(call: Call) -> LeftBehind {
        if matches!(call, Call::Execute) { LeftBehind::Unknown } else { LeftBehind::OnlyRead }
    }

    async fn start(behavior: Behavior) -> Self {
        let server = Server::start(behavior).await;
        Self { provider: provider(&server), server }
    }

    async fn call(&self, call: Call) -> Result<()> {
        let sql = format!("SELECT id FROM {TABLE}");
        let rows = match call {
            Call::Run => self.provider.run(&sql, 10).await?,
            Call::Preview => self.provider.preview(&sql, 10).await?,
            Call::Execute => self.provider.execute(&sql, 10).await?,
            Call::Explain(mode) => return self.provider.explain(&sql, mode).await.map(|_| ()),
        };
        assert_eq!(rows.rows, [["7"]]);
        Ok(())
    }

    fn source_shutdown(&self) -> SourceShutdown {
        self.provider.source_shutdown()
    }

    fn received(&self) -> bool {
        self.server.log().iter().any(|sql| sql.contains(TABLE))
    }

    async fn reached(&self, event: Event) {
        match event {
            Event::StatementStarted => self.server.statement_started().await,
            Event::StopRequested => self.server.stop_requested().await,
        }
    }
}

interruptions!(Scripted);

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

#[tokio::test]
async fn a_recorded_statement_keeps_the_reason_its_plan_was_lost() {
    let recorded = format!("SELECT id FROM {TABLE} WHERE id = ?");
    let server = Server::start(Behavior::LoseConnection).await;
    let error = provider(&server).explain_recorded(&recorded).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
    let server = Server::start(Behavior::Answer).await;
    let error = provider(&server).explain_recorded(&recorded).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidInput, "without its values it can't be planned");
}

/// The same promises on real servers, in the containers dev/smoke-providers.py owns.
mod live {
    use super::*;
    use crate::{
        connect::{Flavor, Scope},
        leaving::{Leaves, Leaving},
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
        let cases =
            [Leaves::AtOnce, Leaves::WithTheAnswer].map(|leaves| [(leaves, &read, false), (leaves, &change, true)]);
        for (leaves, sql, writes) in cases.into_iter().flatten() {
            let provider = provider();
            let (owner, statement) = (provider.clone(), sql.clone());
            let mut leaving = Leaving::start(leaves, async move {
                if writes { owner.execute(&statement, 10).await } else { owner.run(&statement, 10).await }
            });
            tokio::select! {
                () = until_running(&observer, &table, 1) => {}
                ended = &mut leaving.running => panic!("{sql} ended by itself: {ended:?}"),
            }
            let answered = leaving.leave(sql).await;
            // The server answers first and clears its list after that. A statement that went on would be there for longer
            // than this waits.
            until_running(&observer, &table, 0).await;
            if answered {
                assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent);
                assert_eq!(provider.run("SELECT 1", 1).await.unwrap().rows, [[1]], "the connection can be used again");
            } else {
                assert_eq!(provider.source_shutdown(), SourceShutdown::Unconfirmed, "nobody waited for the proof");
            }
        }
        let kept = observer.run(&format!("SELECT id FROM {table} ORDER BY id"), 10).await.unwrap();
        assert_eq!(kept.rows, [[1], [2]], "the cancelled change was rolled back");
        observer.execute(&format!("DROP TABLE {table}"), 10).await.unwrap();
    }
}
