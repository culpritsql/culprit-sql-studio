//! A statement a person started has finished only when SQLite has let go of it.
use crate::{
    SqliteProvider,
    interruptions::{Behavior, Engine, Event, TABLE, interruptions},
};
use culprit_model::{Result, interactive::ExplainMode};
use culprit_protocol::{SourceShutdown, connection::ConnectionSpec};
use rusqlite::Connection;
use std::{sync::Mutex, time::Duration};

#[derive(Clone, Copy, Debug)]
enum Call {
    Run,
    Preview,
    Explain,
}

struct Scripted {
    provider: SqliteProvider,
    /// Deleted with this value.
    _file: tempfile::NamedTempFile,
    /// Holds the file's lock for as long as the test needs it.
    _writer: Mutex<Connection>,
}

impl Engine for Scripted {
    type Call = Call;
    const CALLS: &'static [Call] = &[Call::Run, Call::Preview, Call::Explain];

    fn can_happen(behavior: Behavior, call: Call) -> bool {
        match behavior {
            Behavior::Answer | Behavior::Refuse | Behavior::TimeOut => true,
            // Planning a statement doesn't run it.
            Behavior::RunUntilStopped => !matches!(call, Call::Explain),
            // Its limits are settings of the connection's own library, which can't refuse them.
            Behavior::RefuseLimits => false,
            // SQLite runs inside this process. There is no connection to lose, and an interrupt always ends a query.
            Behavior::LoseConnection | Behavior::LoseAfterRow | Behavior::NeverConfirm => false,
        }
    }

    async fn start(behavior: Behavior) -> Self {
        let file = tempfile::NamedTempFile::new().unwrap();
        let writer = Connection::open(file.path()).unwrap();
        let setup = match behavior {
            Behavior::Answer => format!("CREATE TABLE {TABLE} (id TEXT); INSERT INTO {TABLE} VALUES ('7')"),
            Behavior::TimeOut => format!("CREATE TABLE {TABLE} (id TEXT); BEGIN EXCLUSIVE"),
            Behavior::RunUntilStopped => format!(
                "CREATE VIEW {TABLE} AS WITH RECURSIVE n(id) AS (SELECT 1 UNION ALL SELECT id + 1 FROM n)
                 SELECT max(id) AS id FROM n"
            ),
            _ => "CREATE TABLE another (id TEXT)".into(),
        };
        writer.execute_batch(&setup).unwrap();
        let spec = ConnectionSpec {
            engine: Some(culprit_sqlite_portable::ID),
            database: Some(file.path().display().to_string()),
            ..Default::default()
        };
        Self { provider: SqliteProvider::new(&spec).unwrap(), _file: file, _writer: Mutex::new(writer) }
    }

    async fn call(&self, call: Call) -> Result<()> {
        let sql = format!("SELECT id FROM {TABLE}");
        let rows = match call {
            Call::Run => self.provider.run(&sql, 10).await?,
            Call::Preview => self.provider.preview(&sql, 10).await?,
            Call::Explain => return self.provider.explain(&sql, ExplainMode::Estimated).await.map(|_| ()),
        };
        assert_eq!(rows.rows, [["7"]]);
        Ok(())
    }

    fn source_shutdown(&self) -> SourceShutdown {
        self.provider.source_shutdown()
    }

    /// One worker runs every statement on a file, so it is busy exactly while a statement runs.
    /// There is no server to ask. A plan or a row is the proof, and `call` checks those.
    fn received(&self) -> bool {
        true
    }

    async fn reached(&self, event: Event) {
        while self.provider.reader.is_busy() != (event == Event::StatementStarted) {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
}

interruptions!(Scripted);
