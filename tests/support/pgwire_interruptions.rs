//! PostgreSQL's and YugabyteDB's side of the interruption suite. They speak the same protocol.
use super::{ENGINE, Provider, STOPPED_CHANGE};
use crate::interruptions::{Behavior, Engine, Event, TABLE, interruptions};
use culprit_model::{Result, interactive::ExplainMode, statement_end::LeftBehind};
use culprit_pgwire::scripted_server::{Reply, Server};
use culprit_protocol::{SourceShutdown, connection::ConnectionSpec};

const PLAN: &str = r#"[{"Plan":{"Node Type":"Seq Scan","Relation Name":"scripted_orders","Alias":"scripted_orders","Startup Cost":0.0,"Total Cost":1.0,"Plan Rows":1,"Plan Width":4}}]"#;

#[derive(Clone, Copy, Debug)]
enum Call {
    Run,
    Preview,
    Execute,
    Explain(ExplainMode),
}

struct Scripted {
    provider: Provider,
    server: Server,
}

fn script(behavior: Behavior) -> impl Fn(&str) -> Reply + Send + Sync {
    move |sql| {
        // A cursor's declaration runs nothing. Its fetch does.
        let own = sql.contains("FETCH FORWARD") || (sql.contains(TABLE) && !sql.contains("DECLARE"));
        if !own && behavior == Behavior::RefuseLimits && sql.contains("statement_timeout") {
            return Reply::Refuse("42501");
        }
        if !own {
            return if sql.contains("elevated") { Reply::Row("elevated", "f".into()) } else { Reply::Empty };
        }
        match behavior {
            Behavior::Answer if sql.contains("EXPLAIN") => Reply::Row("QUERY PLAN", PLAN.into()),
            Behavior::Answer | Behavior::RefuseLimits => Reply::Row("id", "7".into()),
            Behavior::Refuse => Reply::Refuse("22012"),
            Behavior::TimeOut => Reply::Refuse("55P03"),
            Behavior::LoseConnection => Reply::LoseConnection,
            Behavior::LoseAfterRow => Reply::LoseAfterRow,
            Behavior::RunUntilStopped => Reply::RunUntilStopped,
            Behavior::NeverConfirm => Reply::NeverConfirm,
        }
    }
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

    fn leaves(call: Call) -> LeftBehind {
        if matches!(call, Call::Execute) { STOPPED_CHANGE } else { LeftBehind::OnlyRead }
    }

    async fn start(behavior: Behavior) -> Self {
        let server = Server::start(script(behavior)).await;
        let spec = ConnectionSpec {
            engine: Some(ENGINE),
            host: "127.0.0.1".into(),
            port: Some(server.port),
            user: Some("reader".into()),
            options: [("sslmode".to_owned(), "disable".to_owned())].into(),
            ..Default::default()
        };
        Self { provider: Provider::new(&spec).unwrap(), server }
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

/// The same promises on real servers, in the containers dev/smoke-providers.py owns.
pub(super) mod live {
    use super::*;
    use crate::leaving::{Leaves, Leaving};
    use culprit_model::{ErrorCode, limits::PREVIEW_TIMEOUT};
    use culprit_protocol::CollectionStop;
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    pub(crate) fn provider() -> Arc<Provider> {
        let setting = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("set {name} to a disposable server"));
        let spec = ConnectionSpec {
            engine: Some(ENGINE),
            host: "127.0.0.1".into(),
            port: Some(setting("CULPRIT_SMOKE_PORT").parse().unwrap()),
            user: Some(setting("CULPRIT_SMOKE_USER")),
            password: Some(setting("CULPRIT_SMOKE_PASSWORD").into()),
            database: Some(setting("CULPRIT_SMOKE_DATABASE")),
            options: [("sslmode".to_owned(), "disable".to_owned())].into(),
            ..Default::default()
        };
        Arc::new(Provider::new(&spec).unwrap())
    }

    async fn table(provider: &Provider, name: &str) -> String {
        let table = format!("culprit_{name}_{}", std::process::id());
        provider.execute(&format!("CREATE TABLE {table} (id INT)"), 10).await.unwrap();
        provider.execute(&format!("INSERT INTO {table} VALUES (1), (2)"), 10).await.unwrap();
        table
    }

    async fn asleep(observer: &Provider) -> i64 {
        let sql = "SELECT count(*) AS asleep FROM pg_stat_activity WHERE wait_event = 'PgSleep'";
        observer.run(sql, 1).await.unwrap().rows[0][0].as_i64().unwrap()
    }

    /// Only one test here makes a statement sleep. A cursor's statement isn't in the server's list under its own text.
    async fn until_asleep(observer: &Provider, expected: i64) {
        let deadline = Instant::now() + Duration::from_secs(4);
        loop {
            let seen = asleep(observer).await;
            if seen == expected {
                break;
            }
            assert!(Instant::now() < deadline, "never saw {expected} asleep, and last {seen:?}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[tokio::test]
    #[ignore = "needs a disposable server that speaks the PostgreSQL protocol"]
    async fn live_statements_answer_and_leave_the_connection_quiet() {
        let provider = provider();
        let table = table(&provider, "answers").await;
        let select = format!("SELECT id FROM {table} ORDER BY id");
        assert_eq!(provider.run(&select, 10).await.unwrap().rows, [[1], [2]]);
        assert_eq!(provider.preview(&select, 10).await.unwrap().rows, [[1], [2]]);
        provider.explain(&select, ExplainMode::Estimated).await.unwrap();
        provider.explain(&select, ExplainMode::Analyze).await.unwrap();
        assert_eq!(provider.run("SELECT 1/0", 1).await.unwrap_err().code, ErrorCode::QueryFailed);
        provider.execute(&format!("UPDATE {table} SET id = id + 10"), 10).await.unwrap();
        assert_eq!(provider.run(&select, 10).await.unwrap().rows, [[11], [12]], "the change committed");
        provider.execute(&format!("DROP TABLE {table}"), 10).await.unwrap();
        assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent);
    }

    #[tokio::test]
    #[ignore = "needs a disposable server that speaks the PostgreSQL protocol"]
    async fn live_a_statement_stops_with_its_caller_or_at_its_limit() {
        let observer = provider();
        let table = table(&observer, "cancels").await;
        let read = "SELECT pg_sleep(20) AS slept".to_owned();
        let change = format!(
            "WITH changed AS (UPDATE {table} SET id = id + 10 RETURNING id)
             SELECT pg_sleep(20) FROM (SELECT count(*) FROM changed) AS every_row"
        );
        let cases =
            [Leaves::AtOnce, Leaves::WithTheAnswer].map(|leaves| [(leaves, &read, false), (leaves, &change, true)]);
        for (leaves, sql, writes) in cases.into_iter().flatten() {
            let provider = provider();
            let (owner, statement) = (provider.clone(), sql.clone());
            let mut leaving = Leaving::start(leaves, async move {
                if writes { owner.execute(&statement, 10).await } else { owner.run(&statement, 10).await }
            });
            tokio::select! {
                () = until_asleep(&observer, 1) => {}
                ended = &mut leaving.running => panic!("{sql} ended by itself: {ended:?}"),
            }
            if leaving.leave(sql).await {
                assert_eq!(asleep(&observer).await, 0, "{sql}: the server has said that it ended");
                assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent);
                assert_eq!(provider.run("SELECT 1", 1).await.unwrap().rows, [[1]], "the connection can be used again");
                continue;
            }
            until_asleep(&observer, 0).await;
            assert_eq!(provider.source_shutdown(), SourceShutdown::Unconfirmed, "nobody waited for the proof");
            let refused = provider.run("SELECT 1", 1).await.unwrap_err();
            assert_eq!(CollectionStop::from_error(&refused), CollectionStop::CancellationUnconfirmed);
        }
        let kept = observer.run(&format!("SELECT id FROM {table} ORDER BY id"), 10).await.unwrap();
        assert_eq!(kept.rows, [[1], [2]], "the cancelled change was rolled back");
        observer.execute(&format!("DROP TABLE {table}"), 10).await.unwrap();

        let started = Instant::now();
        let limited = observer.preview("SELECT pg_sleep(30)", 1).await.unwrap_err();
        assert_eq!(limited.code, ErrorCode::Timeout);
        assert!(!culprit_read::shutdown_unknown(&limited), "{limited:?}");
        assert!(started.elapsed() < PREVIEW_TIMEOUT + Duration::from_secs(3), "{:?}", started.elapsed());
        assert_eq!(observer.source_shutdown(), SourceShutdown::Quiescent);
    }
}
