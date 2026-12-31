//! Native acceptance only: the existing supervisor owns both ephemeral containers and their physical stream.
use super::{actor::Actor, case};
use crate::{
    native,
    read::{NativeRead, QueryRead, ReadSession},
    rows::quote_ident,
};
use culprit_model::{NativeActivityIdentity, plan::digest};
use culprit_postgres_knowledge::secondary_recovery::RecoveryEndpoint;
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_protocol::text_query::MeteredQuery as _;
use culprit_protocol::{
    CollectionBudget, CollectionStop, SourceShutdown, connection::ConnectionSpec, request_work::RequestOrigin,
};
use futures_util::{FutureExt, future::LocalBoxFuture};
use std::{panic::AssertUnwindSafe, time::Duration};
use tokio_util::sync::CancellationToken;

const DATABASE: &str = "culprit_replication";
/// One case waits for the next poll, and then until its standby cancels what blocks the replay.
const CASE_TIMEOUT: Duration = Duration::from_secs(420);
const NATIVE_PHASE_TIMEOUT: Duration = Duration::from_secs(5);
// The reader is at work before the first poll. The second one opens its incident, and the actual standby conflict starts
// right after that. So the 40001 arrives the standby's delay after that poll.
// The same statement works until its timeout, so it is alive beyond the conflict; 57014 is no proof. A statement that only
// sleeps would open no incident.
const READER_STATEMENT_TIMEOUT: Duration = Duration::from_secs(270);
const READER_IDLE_TIMEOUT: Duration = Duration::from_secs(275);
const MAX_ORACLE_READS: u32 = 320;
const READER: &str = "fixture-readable-secondary";
const UNRELATED: &str = "fixture-unrelated-locks";
const UNRELATED_LOCKS: u32 = 4096;
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// How long this standby lets a query hold up its replay before it cancels it. Each of its tests has a pair of its own.
fn recovery_delay_seconds() -> i32 {
    std::env::var("CULPRIT_PG_RECOVERY_DELAY_SECONDS").unwrap().parse().unwrap()
}

/// The standby has cancelled the query by then, also on a busy machine.
fn cancelled_within() -> Duration {
    Duration::from_secs(u64::try_from(recovery_delay_seconds()).unwrap() + 20)
}

pub struct ReadableSecondaryFixture {
    receipt_case: &'static str,
    pub specification: ConnectionSpec,
    pub cancellation: CancellationToken,
    pub reader_identity: NativeActivityIdentity,
    primary: Actor,
    standby: Actor,
    reader: Option<Actor>,
    /// More readers of the same table, which wait and use no CPU.
    sleepers: Vec<Actor>,
    unrelated: Option<Actor>,
    schema: String,
    schema_created: bool,
    oracle_reads: u32,
    initial_conflicts: i64,
    awaited_conflicts: usize,
    replayed_changes: u32,
    observed_lock_rows: i64,
    recovery_conflict_confirmed: bool,
}
impl ReadableSecondaryFixture {
    /// `release` is the one that both servers have to be.
    pub async fn run(
        receipt_case: &'static str,
        release: i32,
        body: for<'a> fn(&'a mut Self) -> LocalBoxFuture<'a, ()>,
    ) {
        let _serial = SERIAL.lock().await;
        let mut fixture = Box::new(Box::pin(Self::open(receipt_case, release)).await);
        let token = fixture.cancellation.clone();
        let completed = case::finish(CASE_TIMEOUT, &token, AssertUnwindSafe(body(&mut fixture)).catch_unwind()).await;
        let cleanup = Box::pin(fixture.cleanup()).await;
        let receipt = super::write_automatic_receipt(
            receipt_case,
            "fixture-cleanup.json",
            &serde_json::json!({
                "cleanup_confirmed":cleanup,"deadline_reached":completed.deadline_reached,
                "fixture_case_seconds":CASE_TIMEOUT.as_secs(),"oracle_reads":fixture.oracle_reads,"oracle_read_cap":MAX_ORACLE_READS,
                "unrelated_advisory_locks":UNRELATED_LOCKS,"observed_native_lock_rows":fixture.observed_lock_rows,
                "max_connections":128,"max_locks_per_transaction":256,"max_prepared_transactions":16,
                "standby_streaming_delay_seconds":recovery_delay_seconds(),"recovery_conflict_response_confirmed":fixture.recovery_conflict_confirmed,
                "reader_statement_timeout_seconds":READER_STATEMENT_TIMEOUT.as_secs(),"reader_idle_timeout_seconds":READER_IDLE_TIMEOUT.as_secs(),
                "fixture_actor_dispatches":fixture.primary.queries+fixture.standby.queries+fixture.reader.iter().chain(&fixture.sleepers).map(|actor|actor.queries).sum::<u32>()+fixture.unrelated.as_ref().map_or(0,|actor|actor.queries),
                "native_cpu":null,"native_cost_measured":false,"source_limits_changed":false,
            }),
        );
        if let Err(panic) = completed.value {
            std::panic::resume_unwind(panic);
        }
        assert!(!completed.deadline_reached, "owned recovery case deadline; cleanup_confirmed={cleanup}");
        assert!(cleanup, "only acknowledged native retirement permits fixture cleanup SQL");
        receipt.unwrap();
    }
    async fn open(receipt_case: &'static str, release: i32) -> Self {
        let roster = crate::DRIVER.roster();
        let engine = roster.require(&culprit_postgres_knowledge::ID).unwrap();
        assert_eq!(std::env::var("CULPRIT_PG_RECOVERY_FIXTURE").as_deref(), Ok("owned-physical-standby"));
        let nonce = std::env::var("CULPRIT_PG_REPLICATION_NONCE").unwrap();
        assert_eq!(nonce, super::owner());
        let specification = |variable: &str| {
            let port = std::env::var(variable).unwrap().parse::<u16>().unwrap();
            assert!(port >= 1024 && port != 5432);
            ConnectionSpec {
                engine: Some(culprit_postgres_knowledge::ID),
                host: "127.0.0.1".into(),
                port: Some(port),
                database: Some(DATABASE.into()),
                user: Some("postgres".into()),
                password: Some(std::env::var("CULPRIT_PG_REPLICATION_PASSWORD").unwrap().into()),
                options: [("sslmode".into(), "disable".into())].into(),
                ..Default::default()
            }
        };
        let primary_spec = specification("CULPRIT_PG_REPLICATION_PRIMARY_PORT");
        let standby_spec = specification("CULPRIT_PG_REPLICATION_STANDBY_PORT");
        assert_ne!(primary_spec.port, standby_spec.port);
        let token = CancellationToken::new();
        let marker = format!("culprit_replication_{nonce}");
        let mut primary = Box::pin(Actor::open(
            &crate::wire::connector(&primary_spec, engine).unwrap(),
            DATABASE,
            &marker,
            "fixture-recovery-control",
            &token,
        ))
        .await
        .unwrap();
        let mut standby = Box::pin(Actor::open(
            &crate::wire::connector(&standby_spec, engine).unwrap(),
            DATABASE,
            &marker,
            "fixture-recovery-control",
            &token,
        ))
        .await
        .unwrap();
        let context = "SELECT pg_catalog.current_setting('server_version_num')::integer AS version,pg_catalog.pg_is_in_recovery() AS recovery,(pg_catalog.pg_control_system()).system_identifier::text AS system,pg_catalog.current_setting('max_connections')::integer AS connections,pg_catalog.current_setting('max_locks_per_transaction')::integer AS locks,pg_catalog.current_setting('max_prepared_transactions')::integer AS prepared";
        let left = primary.one(context, &[]).await.unwrap();
        let right = standby.one(context, &[]).await.unwrap();
        assert_eq!(left.get::<_, i32>("version") / 10000, release);
        assert_eq!(left.get::<_, i32>("version"), right.get::<_, i32>("version"));
        assert!(!left.get::<_, bool>("recovery") && right.get::<_, bool>("recovery"));
        assert_eq!(left.get::<_, String>("system"), right.get::<_, String>("system"));
        for row in [&left, &right] {
            assert_eq!(row.get::<_, i32>("connections"), 128);
            assert_eq!(row.get::<_, i32>("locks"), 256);
            assert_eq!(row.get::<_, i32>("prepared"), 16);
        }
        let delay=standby.one("SELECT extract(epoch FROM pg_catalog.current_setting('max_standby_streaming_delay')::interval)::integer AS delay",&[]).await.unwrap();
        assert_eq!(delay.get::<_, i32>(0), recovery_delay_seconds());
        Self {
            receipt_case,
            specification: standby_spec,
            cancellation: token,
            reader_identity: NativeActivityIdentity { id: "unstarted".into(), generation: "unstarted".into() },
            primary,
            standby,
            reader: None,
            sleepers: Vec::new(),
            unrelated: None,
            schema: format!("culprit_recovery_{nonce}"),
            schema_created: false,
            oracle_reads: 0,
            initial_conflicts: 0,
            awaited_conflicts: 0,
            replayed_changes: 0,
            observed_lock_rows: 0,
            recovery_conflict_confirmed: false,
        }
    }
    pub async fn verify_native_reader_retirement(&self) -> (ClientReadMetrics, ClientReadMetrics) {
        let roster = crate::DRIVER.roster();
        let engine = roster.require(&culprit_postgres_knowledge::ID).unwrap();
        case::require_active(&self.cancellation).unwrap();
        let connector = crate::wire::connector(&self.specification, engine).unwrap();
        let timeout = Box::pin(crate::read::native_acceptance::timeout_confirmed(&connector)).await;
        case::require_active(&self.cancellation).unwrap();
        let cancellation = Box::pin(crate::read::native_acceptance::dropped_caller_confirmed(&connector)).await;
        (timeout, cancellation)
    }
    pub async fn prepare(&mut self) {
        let roster = crate::DRIVER.roster();
        let engine = roster.require(&culprit_postgres_knowledge::ID).unwrap();
        self.primary.execute("SET statement_timeout='1s';SET lock_timeout='1s'").await.unwrap();
        self.remove_leftovers().await;
        self.schema_created = true;
        self.primary
            .execute(&format!(
                "CREATE SCHEMA {};CREATE TABLE {}.items(id integer PRIMARY KEY);INSERT INTO {}.items VALUES(1)",
                quote_ident(&self.schema),
                quote_ident(&self.schema),
                quote_ident(&self.schema)
            ))
            .await
            .unwrap();
        self.wait_for_replay().await;
        // Only this admitted disposable database is reset, to give the native delta a known reset marker.
        self.standby.execute("SELECT pg_catalog.pg_stat_reset()").await.unwrap();
        self.initial_conflicts = self.conflicts().await;
        let connector = crate::wire::connector(&self.specification, engine).unwrap();
        let marker = format!("culprit_replication_{}", super::owner());
        self.unrelated =
            Some(Box::pin(Actor::open(&connector, DATABASE, &marker, UNRELATED, &self.cancellation)).await.unwrap());
        self.unrelated.as_mut().unwrap().execute(&format!("SELECT pg_catalog.pg_advisory_lock(7315,number) FROM pg_catalog.generate_series(1,{UNRELATED_LOCKS}) number")).await.unwrap();
        let reader = Box::pin(self.open_reader(format!(
            "BEGIN;SELECT count(*) FROM (SELECT pg_catalog.generate_series(1,1000000000000) FROM {}.items
             WHERE id=1) AS work",
            quote_ident(&self.schema)
        )))
        .await;
        self.reader_identity = reader.identity.clone();
        self.reader = Some(reader);
    }
    /// A run that was cut off can leave its table, and a reader that still holds it. This server belongs to these tests
    /// alone, and they run one after the other.
    async fn remove_leftovers(&mut self) {
        let readers = format!(
            "SELECT pg_catalog.pg_terminate_backend(pid) FROM pg_catalog.pg_stat_activity
             WHERE application_name IN ('{READER}','{UNRELATED}')"
        );
        self.standby.execute(&readers).await.unwrap();
        self.drop_schema().await.unwrap();
    }
    async fn drop_schema(&mut self) -> culprit_model::Result<()> {
        self.primary.execute(&format!("DROP SCHEMA IF EXISTS {} CASCADE", quote_ident(&self.schema))).await
    }
    /// It holds its lock on the table until its transaction ends.
    async fn open_reader(&self, work: String) -> Actor {
        let roster = crate::DRIVER.roster();
        let engine = roster.require(&culprit_postgres_knowledge::ID).unwrap();
        let connector = crate::wire::connector(&self.specification, engine).unwrap();
        let marker = format!("culprit_replication_{}", super::owner());
        let mut reader =
            Box::pin(Actor::open(&connector, DATABASE, &marker, READER, &self.cancellation)).await.unwrap();
        reader
            .execute(&format!(
                "SET statement_timeout='{}s';SET idle_in_transaction_session_timeout='{}s'",
                READER_STATEMENT_TIMEOUT.as_secs(),
                READER_IDLE_TIMEOUT.as_secs(),
            ))
            .await
            .unwrap();
        reader.start_workload(work).unwrap();
        reader
    }
    /// The server cancels all of them for the next change that it replays, and counts each one.
    pub async fn hold_by_many(&mut self, sessions: usize) {
        for _ in 0..sessions {
            let work = format!(
                "BEGIN;SELECT pg_catalog.pg_sleep({}) FROM {}.items WHERE id=1",
                READER_STATEMENT_TIMEOUT.as_secs(),
                quote_ident(&self.schema)
            );
            let sleeper = Box::pin(self.open_reader(work)).await;
            self.sleepers.push(sleeper);
        }
        let relation = format!("{}.items", self.schema);
        let until = tokio::time::Instant::now() + NATIVE_PHASE_TIMEOUT;
        loop {
            let row = self.oracle("SELECT count(DISTINCT pid) FROM pg_catalog.pg_locks WHERE locktype='relation' AND granted AND mode='AccessShareLock' AND relation=$1::text::regclass", &[&relation]).await;
            if usize::try_from(row.get::<_, i64>(0)).unwrap() >= sessions {
                return;
            }
            assert!(tokio::time::Instant::now() < until, "every reader has to hold the table");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    async fn oracle(
        &mut self,
        sql: &str,
        parameters: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    ) -> tokio_postgres::Row {
        assert!(self.oracle_reads < MAX_ORACLE_READS);
        self.oracle_reads += 1;
        self.standby.one(sql, parameters).await.unwrap()
    }
    async fn wait_for_replay(&mut self) {
        let position =
            self.primary.one("SELECT pg_catalog.pg_current_wal_lsn()::text", &[]).await.unwrap().get::<_, String>(0);
        let until = tokio::time::Instant::now() + NATIVE_PHASE_TIMEOUT;
        loop {
            let row = self.oracle("SELECT pg_catalog.pg_last_wal_replay_lsn()>=$1::text::pg_lsn", &[&position]).await;
            if row.get::<_, Option<bool>>(0) == Some(true) {
                return;
            }
            assert!(tokio::time::Instant::now() < until, "owned catalog replay barrier");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    /// The first poll has to see the reader at work, because one poll alone opens no incident about it.
    /// Until the server says that the reader's statement has run for so long.
    pub async fn wait_until_the_reader_ran_for(&mut self, milliseconds: u32) {
        let pid = self.reader_identity.id.parse::<i32>().unwrap();
        let milliseconds = f64::from(milliseconds);
        let until = tokio::time::Instant::now() + NATIVE_PHASE_TIMEOUT;
        loop {
            let row = self.oracle("SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_stat_activity WHERE pid=$1 AND state='active' AND backend_type='client backend' AND clock_timestamp()-query_start >= $2 * interval '1 millisecond')", &[&pid, &milliseconds]).await;
            if row.get::<_, bool>(0) {
                return;
            }
            assert!(tokio::time::Instant::now() < until, "the reader has to begin its statement");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    /// A new database can have no reset timestamp. Start a known epoch on this disposable standby
    /// before the first sample. The production source only observes this clock.
    pub async fn establish_database_statistics_epoch(&mut self) {
        self.standby
            .execute(
                "SELECT pg_catalog.pg_stat_reset() FROM pg_catalog.pg_stat_database
            WHERE datname = pg_catalog.current_database() AND stats_reset IS NULL",
            )
            .await
            .unwrap();
    }

    pub async fn begin_replay_conflict(&mut self) {
        self.replayed_changes += 1;
        let (schema, change) = (quote_ident(&self.schema), self.replayed_changes);
        let sql = format!("ALTER TABLE {schema}.items ADD COLUMN recovered_{change} integer");
        self.primary.execute(&sql).await.unwrap();
    }
    pub async fn relation_edge_observed(&mut self) -> bool {
        let pid = self.reader_identity.id.parse::<i32>().unwrap();
        let relation = format!("{}.items", self.schema);
        let row=self.oracle("SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_locks waiting JOIN pg_catalog.pg_stat_activity startup ON startup.pid=waiting.pid AND startup.backend_type='startup' AND startup.backend_start IS NOT NULL JOIN pg_catalog.pg_locks held ON held.locktype=waiting.locktype AND held.database=waiting.database AND held.relation=waiting.relation WHERE waiting.locktype='relation' AND NOT waiting.granted AND waiting.mode='AccessExclusiveLock' AND held.granted AND held.mode='AccessShareLock' AND held.pid=$1 AND held.relation=$2::text::regclass), (SELECT count(*) FROM pg_catalog.pg_locks) AS locks",&[&pid,&relation]).await;
        self.observed_lock_rows = row.get("locks");
        assert!(self.observed_lock_rows >= i64::from(UNRELATED_LOCKS));
        row.get(0)
    }
    pub async fn await_native_conflict(&mut self) {
        self.reader.as_mut().unwrap().settle_recovery_conflict(cancelled_within()).await.unwrap();
        self.wait_for_conflicts(1).await;
    }
    pub async fn await_conflicts_of_many(&mut self) {
        for sleeper in &mut self.sleepers {
            sleeper.settle_recovery_conflict(cancelled_within()).await.unwrap();
        }
        self.wait_for_conflicts(self.sleepers.len()).await;
    }
    async fn wait_for_conflicts(&mut self, more: usize) {
        self.awaited_conflicts += more;
        let total = self.initial_conflicts + i64::try_from(self.awaited_conflicts).unwrap();
        let until = tokio::time::Instant::now() + NATIVE_PHASE_TIMEOUT;
        loop {
            if self.conflicts().await >= total {
                break;
            }
            assert!(tokio::time::Instant::now() < until, "real same-database conflict counter must increase");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        self.recovery_conflict_confirmed = true;
        self.wait_for_replay().await;
    }
    async fn conflicts(&mut self) -> i64 {
        self.oracle("SELECT confl_lock FROM pg_catalog.pg_stat_database_conflicts WHERE datid=(SELECT oid FROM pg_catalog.pg_database WHERE datname=current_database())",&[]).await.get(0)
    }
    /// Qualification-only point: SAME native endpoint SQL/decoder with exact held before/final authority.
    /// This is not a canonical capture, episode answer, or permission to call an ended reader a culprit.
    pub async fn recovery_endpoint(
        &self,
        original: RequestOrigin<'_>,
    ) -> (Box<RecoveryEndpoint>, ClientReadMetrics, u32) {
        let roster = crate::DRIVER.roster();
        let engine = roster.require(&culprit_postgres_knowledge::ID).unwrap();
        case::require_active(&self.cancellation).unwrap();
        let connector = crate::wire::connector(&self.specification, engine).unwrap();
        let mut io = ReadSession::new(
            connector,
            CollectionBudget {
                max_queries: 6,
                statement_timeout_ms: 1000,
                total_timeout_ms: 5000,
                total_bytes: 256 * 1024,
                page_bytes: 64 * 1024,
                ..Default::default()
            },
        );
        let result = async {
            let meta = Box::pin(native::metadata::activity(
                &mut io,
                &self.specification.host,
                self.specification.port.unwrap(),
            ))
            .await?;
            let generation = io.connection_generation().ok_or_else(|| CollectionStop::SourceUnavailable.error())?;
            let mut held = native::local_context::SameConnection::new(&mut io, generation);
            let owner = Box::pin(native::local_context::Context::observe(&mut held, &meta))
                .await?
                .ok_or_else(|| CollectionStop::SourceUnavailable.error())?;
            let point = Box::pin(native::readable_secondary_recovery::read(
                &mut EndpointReceipt { reader: &mut held, receipt_case: self.receipt_case },
                &meta,
                original.actor,
            ))
            .await?;
            let final_context = Box::pin(native::local_context::complete(
                &mut held,
                &self.specification.host,
                self.specification.port.unwrap(),
                &meta,
                Some(&owner),
            ))
            .await?;
            if !final_context.full_visibility || !original.matches_scope(&final_context.context) {
                return Err(CollectionStop::SourceChanged.error());
            }
            Ok::<_, culprit_model::Error>(point)
        }
        .await;
        assert_eq!(io.close().await, SourceShutdown::Quiescent);
        let metrics = io.metrics().unwrap();
        let queries = io.queries();
        assert_eq!(queries, 6);
        assert!(!metrics.has_unconfirmed_work());
        assert_eq!((metrics.active_tasks, metrics.untracked_tasks), (0, 0));
        (result.unwrap(), metrics, queries)
    }
    /// Explicit short-probe shutdown is separate from the real replay-conflict acceptance path.
    pub async fn cancel_reader(&mut self) -> u32 {
        let reader = self.reader.as_mut().unwrap();
        let before = reader.cancellation_attempts;
        reader.cancel_and_rollback().await.unwrap();
        assert_eq!(reader.cancellation_attempts, before + 1);
        reader.cancellation_attempts
    }
    pub async fn retire_reader(&mut self) {
        assert!(self.reader.as_mut().unwrap().retire().await);
        let pid = self.reader_identity.id.parse::<i32>().unwrap();
        let generation = self.reader_identity.generation.clone();
        let until = tokio::time::Instant::now() + NATIVE_PHASE_TIMEOUT;
        loop {
            let row=self.oracle("SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_stat_activity WHERE pid=$1 AND backend_start=$2::text::timestamptz)",&[&pid,&generation]).await;
            if !row.get::<_, bool>(0) {
                return;
            }
            assert!(tokio::time::Instant::now() < until, "the exact owned backend must retire");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    async fn cleanup(&mut self) -> bool {
        let mut settled = true;
        for reader in self.reader.iter_mut().chain(&mut self.sleepers) {
            // A test that failed leaves its reader at work. Once the server has stopped it, the table is free.
            let is_stopped = !reader.is_at_work() || reader.cancel_and_rollback().await.is_ok();
            settled &= reader.retire().await && is_stopped;
        }
        if let Some(actor) = &mut self.unrelated {
            settled &= actor.retire().await;
        }
        if settled && self.schema_created && !self.cancellation.is_cancelled() {
            settled &= self.drop_schema().await.is_ok();
        }
        settled &= self.primary.retire().await;
        settled &= self.standby.retire().await;
        settled
    }
}

/// Fixture-only observation of the exact returned native grammar, before the SAME decoder consumes it.
/// No additional dispatch, parser, acceptance rule or source budget is introduced.
struct EndpointReceipt<'a, R> {
    reader: &'a mut R,
    receipt_case: &'static str,
}
#[async_trait::async_trait]
impl<R: QueryRead> QueryRead for EndpointReceipt<'_, R> {
    fn connection_generation(&self) -> Option<u64> {
        self.reader.connection_generation()
    }
    async fn query(&mut self, sql: &str, limit: usize) -> culprit_model::Result<Vec<crate::rows::Row>> {
        let rows = self.reader.query(sql, limit).await?;
        self.record_receipt(sql, limit, &rows);
        Ok(rows)
    }
    async fn query_array_rows(
        &mut self,
        sql: &str,
        values: culprit_pgwire_host::ArrayParameter,
        limit: usize,
    ) -> culprit_model::Result<Vec<crate::rows::Row>> {
        let rows = self.reader.query_array_rows(sql, values, limit).await?;
        self.record_receipt(sql, limit, &rows);
        Ok(rows)
    }
}
impl<R> EndpointReceipt<'_, R> {
    fn record_receipt(&self, sql: &str, limit: usize, rows: &[crate::rows::Row]) {
        let values = rows
            .iter()
            .map(|row| {
                serde_json::json!({
                    "native_source":row.text("native_source"),
                    "native_id":row.text("native_id"),
                    "native_values_column_present":row.value("native_values").is_some(),
                    "native_values":row.text("native_values"),
                })
            })
            .collect::<Vec<_>>();
        super::write_automatic_receipt(
            self.receipt_case,
            "native-endpoint-rows.json",
            &serde_json::json!({
                "template_sha256":digest(sql.as_bytes()),"retained_rows":values,"row_limit":limit,
                "same_production_decoder":true,"additional_native_dispatches":0,
            }),
        )
        .unwrap();
    }
}
