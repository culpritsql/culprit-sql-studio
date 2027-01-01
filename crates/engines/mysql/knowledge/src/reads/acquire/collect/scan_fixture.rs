//! Script the native scan for provider and host tests without a live endpoint.
use super::{Environment, MysqlAcquisition, SnapshotOptions};
use super::{Error, ErrorCode, InstanceRead, Result, SessionHost, SourceShutdown};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

pub(super) const WAITS: &[&str] = &["events_waits_summary_global_by_event_name"];

pub(super) struct ScanReader {
    pub(super) shutdown: SourceShutdown,
    /// Statements that contain one of these are refused.
    pub(super) refused: &'static [&'static str],
    pub(super) closes: Arc<AtomicUsize>,
}

impl crate::reads::session::QueryRead for ScanReader {
    fn connection_generation(&self) -> Option<u64> {
        None
    }
    async fn read(
        &mut self,
        sql: &str,
        _: Vec<crate::reads::session::Value>,
        _: usize,
    ) -> Result<Vec<crate::reads::session::Rec>> {
        use crate::reads::session::Rec;
        use crate::reads::session::Value;
        if self.refused.iter().any(|part| sql.contains(part)) {
            return Err(Error::new(ErrorCode::PermissionDenied, "fixture read denied"));
        }
        if sql.contains("@@version_comment AS comment") {
            return Ok(vec![Rec::from_values(vec![
                ("database_name", Value::from("shop")),
                ("names_case", Value::from(0u64)),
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
        if sql == crate::lock_capture::TABLE_LOCK_LIST_SQL {
            let row = vec![("performance_schema", Value::UInt(0)), ("enabled", Value::Null)];
            return Ok(vec![Rec::from_values(row)]);
        }
        if sql.contains("events_waits_summary_global_by_event_name") {
            return Ok(vec![Rec::from_values(vec![
                ("event", Value::from("wait/io/table/fixture")),
                ("wait_ps", Value::UInt(10_000_000_000)),
                ("tasks", Value::UInt(2)),
            ])]);
        }
        Ok(Vec::new())
    }

    async fn explain(&mut self, _: &str) -> Result<Option<crate::reads::session::Rec>> {
        panic!("the fixture has no recorded statements")
    }
    fn queries_left(&self) -> u32 {
        u32::MAX
    }
    async fn until_innodb_looks_again(&mut self) -> Result<bool> {
        panic!("a scan looks once")
    }
}

#[async_trait::async_trait]
impl culprit_protocol::SettledSession for ScanReader {
    async fn settle_session(&mut self) -> SourceShutdown {
        self.closes.fetch_add(1, Ordering::SeqCst);
        self.shutdown
    }
}

#[derive(Default)]
pub(super) struct Fixture {
    optional_closes: Option<Arc<AtomicUsize>>,
    more_sessions: AtomicUsize,
}
#[cfg(test)]
impl Fixture {
    pub(super) fn with_unconfirmed_followup(closes: Arc<AtomicUsize>) -> Arc<Self> {
        Arc::new(Self { optional_closes: Some(closes), ..Self::default() })
    }
}

impl SessionHost for Fixture {
    type Reader = ScanReader;

    fn target(&self) -> crate::reads::session::Target<'_> {
        crate::reads::session::Target { host: "db.example.invalid", port: 1, database: Some("shop") }
    }
    fn owner(&self) -> culprit_model::Engine {
        culprit_model::Roster::new([&culprit_mysql_portable::PROFILE], &[&crate::ID])
            .unwrap()
            .require(&crate::ID)
            .unwrap()
    }
    fn flavor(&self) -> crate::reads::Flavor {
        crate::reads::Flavor::Mysql
    }
    fn version(&self) -> Option<&str> {
        None
    }
    fn source_shutdown(&self) -> SourceShutdown {
        if self.optional_closes.as_ref().is_some_and(|count| count.load(Ordering::SeqCst) > 0) {
            SourceShutdown::Unconfirmed
        } else {
            SourceShutdown::Quiescent
        }
    }
    fn application(self: &Arc<Self>, _: crate::reads::session::Scope) -> Self::Reader {
        panic!("the scripted scan owns its original connection")
    }
    fn bounded(self: &Arc<Self>, _: culprit_protocol::CollectionBudget) -> Self::Reader {
        let Some(closes) = self.optional_closes.clone() else {
            let checked = InstanceRead::ALL.iter().filter(|read| read.declared().checked.is_some()).count();
            let asked_before = self.more_sessions.fetch_add(1, Ordering::SeqCst);
            assert!(asked_before < checked, "nobody asked this scan for more than what its checks look at");
            return ScanReader { shutdown: SourceShutdown::Quiescent, refused: &[], closes: Arc::default() };
        };
        assert_eq!(closes.load(Ordering::SeqCst), 0, "the previous optional scan did not confirm shutdown");
        ScanReader { shutdown: SourceShutdown::Unconfirmed, refused: &[], closes }
    }
}

pub(super) fn fixture_route() -> Arc<Fixture> {
    Arc::new(Fixture::default())
}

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
        ScanReader { shutdown, refused: if deny_waits { WAITS } else { &[] }, closes: Arc::default() },
    )
    .await
}
