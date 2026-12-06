//! Script the native scan for provider and host tests without a live endpoint.
use super::{Connector, Error, ErrorCode, OwnedRead, Result, SourceShutdown};
#[cfg(feature = "native-test-support")]
use super::{Environment, MysqlAcquisition, SnapshotOptions};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

pub(super) struct ScanReader {
    pub(super) shutdown: SourceShutdown,
    pub(super) deny_waits: bool,
    pub(super) closes: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl crate::read::QueryRead for ScanReader {
    async fn read(&mut self, sql: &str, _: Vec<mysql_async::Value>, _: usize) -> Result<Vec<crate::rows::Rec>> {
        use crate::rows::Rec;
        use mysql_async::Value;
        if sql.contains("@@version_comment AS comment") {
            return Ok(vec![Rec::from_values(vec![
                ("database_name", Value::from("shop")),
                ("version", Value::from("8.4.11")),
                ("now", Value::from("2026-03-04T12:00:00Z")),
                ("log_output", Value::from("FILE")),
                ("user_name", Value::from("observer@localhost")),
            ])]);
        }
        if sql.contains("SHOW REPLICA STATUS") {
            return Ok(vec![Rec::from_values(vec![
                ("Channel_Name", Value::from("orders")),
                ("Source_Host", Value::from("upstream.example.invalid")),
                ("Replica_IO_Running", Value::from("Yes")),
                ("Replica_SQL_Running", Value::from("Yes")),
                ("Seconds_Behind_Source", Value::UInt(3_630)),
                ("SQL_Delay", Value::UInt(3_600)),
                ("Read_Source_Log_Pos", Value::UInt(9_007_199_254_740_993)),
            ])]);
        }
        if sql.contains("SHOW GLOBAL STATUS") && sql.contains("Aborted_connects") {
            return Ok(vec![Rec::from_values(vec![
                ("variable_name", Value::from("Aborted_connects")),
                ("value", Value::UInt(0)),
            ])]);
        }
        if sql.contains("events_waits_summary_global_by_event_name") {
            if self.deny_waits {
                return Err(Error::new(ErrorCode::PermissionDenied, "fixture waits denied"));
            }
            return Ok(vec![Rec::from_values(vec![
                ("event", Value::from("wait/io/table/fixture")),
                ("wait_ps", Value::UInt(10_000_000_000)),
                ("tasks", Value::UInt(2)),
            ])]);
        }
        Ok(Vec::new())
    }

    async fn explain(&mut self, _: &str) -> Result<Option<crate::rows::Rec>> {
        panic!("the fixture has no recorded statements")
    }
}

#[async_trait::async_trait]
impl OwnedRead for ScanReader {
    fn query_count(&self) -> u32 {
        0
    }

    fn read_metrics(&self) -> Option<culprit_read::ClientReadMetrics> {
        None
    }

    async fn close(&mut self) -> SourceShutdown {
        self.closes.fetch_add(1, Ordering::SeqCst);
        self.shutdown
    }
}

pub(super) fn fixture_route() -> Arc<Connector> {
    Arc::new(
        Connector::new(&culprit_protocol::connection::ConnectionSpec {
            engine: Some(culprit_mysql_knowledge::ID),
            host: "db.example.invalid".into(),
            port: Some(1),
            database: Some("shop".into()),
            user: Some("observer".into()),
            password: Some("unused".into()),
            ..Default::default()
        })
        .unwrap(),
    )
}

#[cfg(feature = "native-test-support")]
pub async fn acquire_scan_fixture(
    options: &SnapshotOptions,
    shutdown: SourceShutdown,
    deny_waits: bool,
) -> Result<MysqlAcquisition> {
    super::acquire_with_reader(
        &fixture_route(),
        Environment::Local,
        "example",
        options,
        ScanReader { shutdown, deny_waits, closes: Arc::default() },
    )
    .await
}
