//! One nonce-owned XE target and producer owner, shared by native scan/collector acceptance and the cost experiment.
use crate::{
    conn::{MsClient, SessionKind, execute, map_error, query},
    read::{integer, invalid_data, text},
    test_support::{OwnedSourceFixture, connect, receipt_directory, save_cost_receipt, verify_owned_source},
};
use culprit_model::Result;
use culprit_mssql_knowledge::deadlock_history::reads::system_health::fixture::TargetOptions;
use culprit_protocol::CollectionStop;
use futures_util::{FutureExt, future::BoxFuture};
use std::panic::AssertUnwindSafe;
use std::time::Duration;

const CONTROL_TIMEOUT: Duration = Duration::from_secs(5);
const TARGET_FIELDS: &str = "SELECT TOP(5) f.name,CONVERT(nvarchar(4000),f.value) AS value FROM sys.server_event_sessions c JOIN sys.server_event_session_targets t ON t.event_session_id=c.event_session_id JOIN sys.server_event_session_fields f ON f.event_session_id=c.event_session_id AND f.object_id=t.target_id WHERE c.name=N'system_health' AND t.name=N'event_file' AND t.package=N'package0'";
const NATIVE_SETUP: &str = "SELECT CONVERT(nvarchar(4000),SERVERPROPERTY('ErrorLogFileName')) AS error_log,
    CASE WHEN EXISTS(SELECT 1 FROM sys.dm_xe_sessions WHERE name=N'system_health') THEN 1 ELSE 0 END AS running,
    max_dispatch_latency AS dispatch_ms FROM sys.server_event_sessions WHERE name=N'system_health'";
const STOP: &str = "IF EXISTS(SELECT 1 FROM sys.dm_xe_sessions WHERE name=N'system_health') ALTER EVENT SESSION [system_health] ON SERVER STATE=STOP;";
const DROP_TARGET: &str = "IF EXISTS(SELECT 1 FROM sys.server_event_sessions c JOIN sys.server_event_session_targets t ON t.event_session_id=c.event_session_id WHERE c.name=N'system_health' AND t.name=N'event_file') ALTER EVENT SESSION [system_health] ON SERVER DROP TARGET package0.event_file;";
const START: &str = "ALTER EVENT SESSION [system_health] ON SERVER STATE=START;";
#[cfg(feature = "native-test-support")]
const WRITTEN_BUFFERS: &str =
    "SELECT buffer_processed_count AS written FROM sys.dm_xe_sessions WHERE name=N'system_health'";
const TABLE: &str = "dbo.culprit_configured_deadlock_fixture";

#[derive(PartialEq, Eq)]
struct OriginalTarget {
    options: TargetOptions,
    directory: String,
    running: bool,
    dispatch_seconds: u32,
}
impl OriginalTarget {
    async fn read(fixture: &OwnedSourceFixture) -> Result<Self> {
        tokio::time::timeout(CONTROL_TIMEOUT, Self::read_native(fixture))
            .await
            .map_err(|_| CollectionStop::CancellationUnconfirmed.error())?
    }

    async fn read_native(fixture: &OwnedSourceFixture) -> Result<Self> {
        let mut admin = administrative_client(fixture).await?;
        let options =
            culprit_mssql_knowledge::deadlock_history::reads::system_health::fixture::TargetOptions::from_rows(
                query(&mut admin, TARGET_FIELDS).await.map_err(map_error)?,
            )?;
        let metadata = query(&mut admin, NATIVE_SETUP).await.map_err(map_error)?;
        let [metadata] = metadata.as_slice() else { return Err(invalid_data()) };
        let log = text(metadata, "error_log")?;
        let separator = log.rfind(['/', '\\']).ok_or_else(invalid_data)?;
        let directory = log[..=separator].to_owned();
        let running = match integer(metadata, "running")? {
            0 => false,
            1 => true,
            _ => return Err(invalid_data()),
        };
        // The catalog stores milliseconds. ALTER EVENT SESSION only accepts whole seconds.
        let millis = u32::try_from(integer(metadata, "dispatch_ms")?).map_err(|_| invalid_data())?;
        if !millis.is_multiple_of(1000) {
            return Err(invalid_data());
        }
        Ok(Self { options, directory, running, dispatch_seconds: millis / 1000 })
    }

    fn install_sql(&self, path: &str) -> String {
        let dispatch = dispatch_sql(1);
        format!(
            "{STOP}{DROP_TARGET}{dispatch}ALTER EVENT SESSION [system_health] ON SERVER ADD TARGET package0.event_file(SET {});{START}{STOP}{START}",
            self.options.with_filename(path)
        )
    }

    fn restore_sql(&self) -> String {
        let resume = if self.running { START } else { "" };
        let dispatch = dispatch_sql(self.dispatch_seconds);
        format!(
            "{STOP}{DROP_TARGET}{dispatch}ALTER EVENT SESSION [system_health] ON SERVER ADD TARGET package0.event_file(SET {});{resume}DROP TABLE IF EXISTS {TABLE};",
            self.options.with_filename(&self.options.filename)
        )
    }
}

fn dispatch_sql(seconds: u32) -> String {
    let latency = match seconds {
        0 => "INFINITE".to_owned(),
        seconds => format!("{seconds} SECONDS"),
    };
    format!("ALTER EVENT SESSION [system_health] ON SERVER WITH (MAX_DISPATCH_LATENCY={latency});")
}

async fn administrative_client(fixture: &OwnedSourceFixture) -> Result<MsClient> {
    let mut client =
        connect(&fixture.connection_config(&fixture.database, "culprit-owned-xe-fixture"), SessionKind::User).await?;
    // The same held administrative socket proves the full native nonce before every mutation or restoration.
    verify_owned_source(&mut client).await?;
    Ok(client)
}

async fn owned_batch(fixture: &OwnedSourceFixture, sql: &str) -> Result<()> {
    tokio::time::timeout(CONTROL_TIMEOUT, async {
        let mut client = administrative_client(fixture).await?;
        execute(&mut client, sql).await.map_err(map_error)
    })
    .await
    .map_err(|_| CollectionStop::CancellationUnconfirmed.error())?
}

async fn plant_deadlock(fixture: &OwnedSourceFixture, from: &str, file_stem: &str) -> Result<()> {
    owned_batch(
        fixture,
        &format!("CREATE TABLE {TABLE}(id int NOT NULL PRIMARY KEY,n int);INSERT {TABLE} VALUES(1,0),(2,0);"),
    )
    .await?;
    collide(fixture).await?;
    owned_batch(fixture, &await_report(from, file_stem)).await?;
    // Only this disposable fixture's target is flushed. The configured-file collector never reads target_data or does DDL.
    owned_batch(fixture, &format!("{STOP}{START}")).await
}

/// SQL Server often writes its report only after the victim got its error, and a stopped session wouldn't get it any more.
fn await_report(from: &str, file_stem: &str) -> String {
    let files = culprit_mssql_knowledge::deadlock_history::reads::system_health::fixture::quote(file_stem);
    format!(
        "DECLARE @until datetime2=DATEADD(second,4,SYSUTCDATETIME());
        WHILE NOT EXISTS(SELECT 1 FROM sys.fn_xe_file_target_read_file(N'{files}*.xel',NULL,NULL,NULL)
            WHERE object_name=N'xml_deadlock_report' AND CAST(timestamp_utc AS datetime2)>=CONVERT(datetime2,N'{from}',127))
        BEGIN
            IF SYSUTCDATETIME()>@until THROW 50000,N'SQL Server wrote no report about the deadlock',1;
            WAITFOR DELAY '00:00:00.050';
        END"
    )
}

async fn collide(fixture: &OwnedSourceFixture) -> Result<()> {
    let mut first = administrative_client(fixture).await?;
    let mut second = administrative_client(fixture).await?;
    execute(&mut first, &format!("SET LOCK_TIMEOUT 10000;BEGIN TRAN;UPDATE {TABLE} SET n=1 WHERE id=1"))
        .await
        .map_err(map_error)?;
    execute(&mut second, &format!("SET LOCK_TIMEOUT 10000;BEGIN TRAN;UPDATE {TABLE} SET n=2 WHERE id=2"))
        .await
        .map_err(map_error)?;
    let first_sql = format!("UPDATE {TABLE} SET n=1 WHERE id=2;COMMIT;");
    let second_sql = format!("UPDATE {TABLE} SET n=2 WHERE id=1;COMMIT;");
    // No spawned/detached actors: both original transactions settle before fixture flushing or source capture.
    let (first_result, second_result) =
        tokio::join!(execute(&mut first, &first_sql), execute(&mut second, &second_sql));
    let victim = |result: &std::result::Result<(), tiberius::error::Error>| matches!(result, Err(tiberius::error::Error::Server(error)) if error.code() == 1205);
    let completed =
        (first_result.is_ok() && victim(&second_result)) || (second_result.is_ok() && victim(&first_result));
    drop((first, second));
    assert!(completed, "SQL Server has to end one of both transactions: {first_result:?}, {second_result:?}");
    Ok(())
}

/// How the event session names its file. SQL Server accepts all three.
#[derive(Clone, Copy)]
pub enum EventFile {
    Absolute,
    /// Only a name, as on a server that nobody configured. SQL Server puts the file into its own log folder.
    #[cfg(feature = "native-test-support")]
    Name,
    /// A relative path with a folder.
    #[cfg(feature = "native-test-support")]
    InFolder,
}

pub struct Fixture {
    pub(crate) admitted: OwnedSourceFixture,
    pub(crate) from: String,
    pub(crate) file_stem: String,
    additional_sessions: Vec<String>,
}
impl Fixture {
    #[cfg(feature = "native-test-support")]
    pub fn provider(&self) -> crate::MssqlProvider {
        let config = self.admitted.connection_config(&self.admitted.database, "culprit");
        crate::MssqlProvider {
            endpoint_host: "127.0.0.1".into(),
            endpoint_port: self.admitted.port,
            environment: culprit_model::Environment::Development,
            pool: std::sync::Arc::new(crate::Pool::new(config, None)),
        }
    }

    pub(crate) async fn admin(&self) -> Result<MsClient> {
        administrative_client(&self.admitted).await
    }

    pub(crate) async fn batch(&self, sql: &str) -> Result<()> {
        owned_batch(&self.admitted, sql).await
    }

    #[cfg(feature = "native-test-support")]
    pub async fn shared_history_origin(
        &self,
    ) -> Result<(crate::MssqlProvider, culprit_model::SharedResourceIdentity, String)> {
        let mut reader = crate::read::ReadSession::new(
            self.admitted.pool.clone(),
            culprit_protocol::CollectionBudget { max_queries: 2, ..Default::default() },
        );
        let original = crate::instance::read(&mut reader).await;
        if reader.close().await != culprit_protocol::SourceShutdown::Quiescent {
            return Err(CollectionStop::CancellationUnconfirmed.error());
        }
        let (owner, until) = original?;
        if !owner.supports_system_health() {
            return Err(invalid_data());
        }
        Ok((self.admitted.provider(), owner.identity, until))
    }

    #[cfg(feature = "native-test-support")]
    pub async fn cycle_and_stop_emitter(&self) -> Result<()> {
        self.batch(&format!("{STOP}{START}{STOP}")).await
    }

    /// Keep a second graph in memory. A read of the live target would still flush it,
    /// but the server's dispatch timer cannot race the scan.
    #[cfg(feature = "native-test-support")]
    pub async fn deadlock_in_memory(&self) -> Result<()> {
        self.batch(&format!("{STOP}{}{START}", dispatch_sql(0))).await?;
        collide(&self.admitted).await
    }

    /// How many buffers SQL Server has written out of the memory of the session since its start.
    #[cfg(feature = "native-test-support")]
    pub async fn written_buffers(&self) -> Result<i64> {
        tokio::time::timeout(CONTROL_TIMEOUT, async {
            let mut admin = self.admin().await?;
            let rows = query(&mut admin, WRITTEN_BUFFERS).await.map_err(map_error)?;
            let [row] = rows.as_slice() else { return Err(invalid_data()) };
            integer(row, "written")
        })
        .await
        .map_err(|_| CollectionStop::CancellationUnconfirmed.error())?
    }

    pub(crate) async fn native_time(&self) -> Result<String> {
        tokio::time::timeout(CONTROL_TIMEOUT, async {
            let mut admin = self.admin().await?;
            let rows = query(&mut admin, "SELECT CONVERT(varchar(40),SYSUTCDATETIME(),127)+'Z' AS observed_at")
                .await
                .map_err(map_error)?;
            let [row] = rows.as_slice() else { return Err(invalid_data()) };
            culprit_model::time::canonical_time(&text(row, "observed_at")?)
        })
        .await
        .map_err(|_| CollectionStop::CancellationUnconfirmed.error())?
    }

    #[cfg(test)]
    pub(crate) fn additional_session(&mut self, suffix: &str) -> Result<String> {
        if suffix.is_empty() || !suffix.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_') {
            return Err(invalid_data());
        }
        let session = format!("{}_{}", self.admitted.database, suffix);
        if session.len() > 128 || self.additional_sessions.contains(&session) {
            return Err(invalid_data());
        }
        self.additional_sessions.push(session.clone());
        Ok(session)
    }
}

pub async fn run<T>(
    name: &str,
    file: EventFile,
    work: impl for<'a> FnOnce(&'a mut Fixture) -> BoxFuture<'a, Result<T>>,
) -> Result<T> {
    let directory = receipt_directory();
    let admitted = OwnedSourceFixture::open("culprit").await?;
    let original = OriginalTarget::read(&admitted).await?;
    // SQL Server keeps the old files when the target is removed. Wildcard reads
    // must not include another case that ran in the same disposable database.
    if name.is_empty() || !name.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')) {
        return Err(invalid_data());
    }
    let stem = format!("{}_{name}", admitted.database);
    let file_stem = format!("{}{stem}", original.directory);
    let (path, readable) = match file {
        EventFile::Absolute => (format!("{file_stem}.xel"), true),
        #[cfg(feature = "native-test-support")]
        EventFile::Name => (format!("{stem}.xel"), true),
        #[cfg(feature = "native-test-support")]
        EventFile::InFolder => (format!("{stem}/{stem}.xel"), false),
    };
    let mut fixture = Fixture { admitted, file_stem, from: String::new(), additional_sessions: vec![] };
    fixture.from = fixture.native_time().await?;
    let outcome = AssertUnwindSafe(async {
        fixture.batch(&original.install_sql(&path)).await?;
        if readable {
            plant_deadlock(&fixture.admitted, &fixture.from, &fixture.file_stem).await?;
        }
        work(&mut fixture).await
    })
    .catch_unwind()
    .await;
    let mut restore = String::new();
    for session in &fixture.additional_sessions {
        restore.push_str(&format!(
            "IF EXISTS(SELECT 1 FROM sys.server_event_sessions WHERE name=N'{session}') BEGIN IF EXISTS(SELECT 1 FROM sys.dm_xe_sessions WHERE name=N'{session}') ALTER EVENT SESSION [{session}] ON SERVER STATE=STOP; DROP EVENT SESSION [{session}] ON SERVER; END;"
        ));
    }
    restore.push_str(&original.restore_sql());
    let restored = async {
        fixture.batch(&restore).await?;
        if OriginalTarget::read(&fixture.admitted).await? != original {
            return Err(invalid_data());
        }
        Ok(())
    }
    .await;
    let written = save_cost_receipt(
        &directory,
        &format!("{name}-fixture"),
        &serde_json::json!({
            "case":name,"restored_original_target":restored.is_ok(),"additional_session_count":fixture.additional_sessions.len(),
            "case_error":outcome.as_ref().ok().and_then(|result|result.as_ref().err()).map(|error|error.code),
            "body_panicked":outcome.is_err(),"owned_file_cleanup":"disposable fixture container teardown",
            "original_file_target_parameters":{"max_file_size":original.options.max_file_size,"max_rollover_files":original.options.max_rollover_files},
            "administrative_fixture_setup_in_source_metrics":false,"production_admission":"unqualified",
            "native_cpu_io_cost_qualified":false,"server_file_scan_work_bounded":false,
        }),
    );
    restored?;
    written?;
    match outcome {
        Ok(result) => result,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

#[cfg(test)]
mod tests;
