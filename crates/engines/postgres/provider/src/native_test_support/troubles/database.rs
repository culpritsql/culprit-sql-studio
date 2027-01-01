//! What a healthy PostgreSQL 18 with one database answers to the statements that the collector sends it.
//!
//! The columns and their types are those of the documentation, which also says what an empty value means. The columns
//! that a statement names itself are as its reader's own fixtures have them, which came from real servers.
//! https://www.postgresql.org/docs/18/monitoring-stats.html
//! https://www.postgresql.org/docs/18/view-pg-replication-slots.html
//! https://www.postgresql.org/docs/18/view-pg-sequences.html
use super::catalog;
use culprit_pgwire::scripted_server::Reply;
use culprit_postgres_knowledge::family::server_log::connection::log_server::LogServer;
use culprit_read::scripted_trouble::{Moment, ServerTime};
use serde_json::{Value, json};
use std::{collections::BTreeMap, time::Duration};

pub(super) const DATABASE: &str = "shop";
pub(super) const DATABASE_OID: &str = "16384";

/// What differs between the releases that these tests play.
pub(super) struct Release {
    version: &'static str,
    build: &'static str,
    pub(super) extension: &'static str,
    /// The columns of `pg_stat_statements` that this one has under another name, or not at all.
    pub(super) renamed: &'static [(&'static str, Option<&'static str>)],
    /// The function that tells the last value of a sequence.
    last_value: &'static str,
    /// Where that function keeps its lock until the statement ends, the reader first asks how many more the server has room
    /// for.
    free_places: Option<u32>,
}

const CURRENT: Release = Release {
    version: "180000",
    build: "PostgreSQL 18.0 on x86_64-pc-linux-gnu, compiled by gcc 13.2.0, 64-bit",
    extension: "1.12",
    renamed: &[],
    last_value: "pg_catalog.pg_get_sequence_data(",
    free_places: None,
};
/// It says how often it evicted statements, but not since when it has counted one.
/// https://github.com/postgres/postgres/tree/REL_16_STABLE/contrib/pg_stat_statements
pub(super) const RELEASE_16: Release = Release {
    version: "160000",
    build: "PostgreSQL 16.0 on x86_64-pc-linux-gnu, compiled by gcc 12.2.0, 64-bit",
    extension: "1.10",
    renamed: &[
        ("shared_blk_read_time", Some("blk_read_time")),
        ("shared_blk_write_time", Some("blk_write_time")),
        ("local_blk_read_time", None),
        ("local_blk_write_time", None),
        ("wal_buffers_full", None),
        ("jit_deform_count", None),
        ("jit_deform_time", None),
        ("parallel_workers_to_launch", None),
        ("parallel_workers_launched", None),
        ("stats_since", None),
        ("minmax_stats_since", None),
    ],
    last_value: "pg_catalog.pg_sequence_last_value(",
    free_places: Some(6_388),
};
pub(super) const ADDRESS: &str = "10.0.0.4";
pub(super) const PORT: &str = "5432";

/// A row as text, by column.
pub(super) type Fields = Vec<(&'static str, Option<String>)>;

/// Everything that its views show at one moment. A trouble changes some of it.
pub(super) struct Database {
    pub(super) release: &'static Release,
    pub(super) at: Moment,
    /// Each trouble has a server of its own. What happens to a whole server also concerns every database on it.
    system: String,
    /// The views that have one row for the server, for the database or for a subscription.
    pub(super) counters: BTreeMap<&'static str, Value>,
    pub(super) sequence: Fields,
    /// The last number that it gave out.
    pub(super) told: i32,
    /// The login may not read another one.
    pub(super) hides_a_sequence: bool,
    /// Who keeps old rows, by the view that shows it.
    pub(super) holders: Vec<(&'static str, Value)>,
    pub(super) slots: Vec<Value>,
    /// Who has an open transaction that writes to a table of the subscription.
    writers: Vec<Fields>,
    pub(super) sessions: Vec<Fields>,
    /// How often the one statement of the server ran. Each time took it half a millisecond.
    pub(super) calls: i64,
    /// The one of them that has too many subtransactions.
    overflowed: Option<u32>,
    pub(super) jobs: Option<super::jobs::Jobs>,
    /// What the server has written into the file of its log.
    pub(super) log: String,
    /// Whether somebody has created the function for it.
    pub(super) gives_out_its_log: bool,
}

pub(super) fn some(value: impl ToString) -> Option<String> {
    Some(value.to_string())
}

/// The first entry of each log.
fn says_that_it_is_ready(at: Moment) -> String {
    let time = (at.lasts_from - Duration::from_secs(40 * 86_400)).format("%Y-%m-%d %H:%M:%S%.3f UTC").to_string();
    let message = "database system is ready to accept connections";
    let rest = json!({
        "pid": 1, "session_id": "6870c1a0.1", "line_num": 6, "session_start": time, "error_severity": "LOG",
        "state_code": "00000", "message": message, "backend_type": "postmaster", "query_id": 0,
    });
    // The server writes the time first.
    format!("{{\"timestamp\":\"{time}\",{}\n", &rest.to_string()[1..])
}

/// The number that this server got when it was created.
pub(super) fn system_of(kind: &str) -> String {
    let created = kind.bytes().fold(0, |number: u64, byte| (number * 31 + u64::from(byte)) % 1_000_000_007);
    (7_391_204_418_812_034_112 + created).to_string()
}

impl Database {
    pub(super) fn healthy(at: Moment, kind: &str) -> Self {
        let reset = in_its_zone(at.lasts_from - Duration::from_secs(30 * 86_400));
        let counters = [
            ("pg_stat_database", sessions_and_blocks(&reset)),
            ("pg_database", json!({"datname": DATABASE, "xid_age": 1_204_331, "mxid_age": 311})),
            (
                "pg_stat_database_conflicts",
                json!({
                    "datid": DATABASE_OID, "datname": DATABASE, "confl_tablespace": 0, "confl_lock": 0,
                    "confl_snapshot": 0, "confl_bufferpin": 0, "confl_deadlock": 0, "confl_active_logicalslot": 0,
                    "stats_reset": reset,
                }),
            ),
            (
                "pg_stat_archiver",
                json!({
                    "archived_count": 4_211, "last_archived_wal": "000000010000001700000042",
                    "last_archived_time": in_its_zone(at.now - Duration::from_secs(20)), "failed_count": 0,
                    "last_failed_wal": null, "last_failed_time": null, "stats_reset": reset,
                }),
            ),
            (
                "pg_stat_bgwriter",
                json!({"buffers_clean": 88_120, "maxwritten_clean": 12, "buffers_alloc": 9_310_204, "stats_reset": reset}),
            ),
            (
                "pg_stat_checkpointer",
                json!({
                    "num_timed": 8_630, "num_requested": 14, "num_done": 8_644, "restartpoints_timed": 0,
                    "restartpoints_req": 0, "restartpoints_done": 0, "write_time": 90_311_204.0,
                    "sync_time": 41_230.0, "buffers_written": 5_120_774, "slru_written": 9_120, "stats_reset": reset,
                }),
            ),
            (
                "pg_stat_wal",
                json!({
                    "wal_records": 912_004_113u64, "wal_fpi": 4_110_230, "wal_bytes": 98_412_004_113u64,
                    "wal_buffers_full": 311, "stats_reset": reset,
                }),
            ),
            (
                "pg_stat_io",
                json!({
                    "backend_type": "client backend", "object": "relation", "context": "normal", "reads": 310_224,
                    "read_bytes": 2_541_355_008u64, "read_time": 0.0, "writes": 1_204, "write_bytes": 9_863_168,
                    "write_time": 0.0, "writebacks": 0, "writeback_time": 0.0, "extends": 20_411,
                    "extend_bytes": 167_206_912, "extend_time": 0.0, "hits": 812_004_551u64, "evictions": 210_334,
                    "reuses": null, "fsyncs": 0, "fsync_time": 0.0, "stats_reset": reset,
                }),
            ),
        ];
        Self {
            release: &CURRENT,
            at,
            system: system_of(kind),
            counters: counters.into(),
            sequence: vec![
                ("sequence_oid", some(16_412)),
                ("database_oid", some(DATABASE_OID)),
                ("name", some("public.orders_id_seq")),
                ("table_name", some("public.orders")),
                ("step", some(1)),
                ("min_value", some(1)),
                ("max_value", some(i32::MAX)),
                ("cycle", some("f")),
            ],
            told: 1_204,
            hides_a_sequence: false,
            holders: vec![],
            slots: vec![],
            writers: vec![],
            sessions: vec![],
            calls: 91_204,
            overflowed: None,
            jobs: None,
            log: says_that_it_is_ready(at),
            gives_out_its_log: true,
        }
    }

    fn free_places(&self) -> (&'static str, Option<String>) {
        ("free_places", self.release.free_places.map(|free| free.to_string()))
    }

    pub(super) fn version(&self) -> u32 {
        self.release.version.parse().unwrap()
    }

    pub(super) fn now(&self) -> String {
        iso(self.at.now)
    }

    /// The server's processes are older than anything else that a trouble shows.
    fn started(&self) -> String {
        iso(self.at.lasts_from - Duration::from_secs(40 * 86_400))
    }

    /// Other values for some columns of a view that shows one row.
    pub(super) fn counts(&mut self, view: &'static str, changed: Value) {
        let row = self.counters.entry(view).or_insert_with(|| json!({})).as_object_mut().unwrap();
        row.extend(changed.as_object().unwrap().clone());
    }

    /// Zero as soon as it does.
    pub(super) fn until_it_lasts(&self) -> Duration {
        (self.at.lasts_from - self.at.now).to_std().unwrap_or_default()
    }

    /// Since the trouble began, also when it is over.
    pub(super) fn has_lasted(&self) -> Duration {
        (self.at.now - self.at.lasts_from).to_std().unwrap_or_default()
    }

    /// A slot whose consumer went away, with other values for some columns.
    pub(super) fn has_a_slot(&mut self, name: &str, changed: Value) {
        let gone = self.at.lasts_from - Duration::from_secs(7_200);
        let columns = ["wal_status", "safe_wal_size", "two_phase", "two_phase_at", "conflicting", "inactive_since"];
        let columns = columns.into_iter().chain(["invalidation_reason", "failover", "synced"]);
        let mut slot = json!({
            "kind": "slot", "name": name, "slot_type": "logical", "active": false, "database": DATABASE,
            "database_oid": DATABASE_OID, "xmin": null, "catalog_xmin": "88112", "slot_name": name, "active_pid": null,
            "backend_start": null, "restart_lsn": "17/42000028", "confirmed_flush_lsn": "17/42000060",
            "plugin": "pgoutput", "temporary": false, "wal_status": "reserved", "safe_wal_size": "1073741824",
            "two_phase": "false", "two_phase_at": null, "conflicting": "false", "inactive_since": iso(gone),
            "inactive_s": (self.at.now - gone).num_seconds().to_string(), "invalidation_reason": null,
            "failover": "false", "synced": "false",
            "column_availability": columns.map(|name| (name.to_owned(), json!(true))).collect::<serde_json::Map<_, _>>(),
            "kept": "16777216", "server_version_num": self.release.version, "read_database_oid": DATABASE_OID,
            "read_standby": false, "observed_at": self.now(), "full_visibility": true,
        });
        slot.as_object_mut().unwrap().extend(changed.as_object().unwrap().clone());
        self.slots.push(slot);
    }

    /// A session that did something in a transaction and left it open.
    pub(super) fn keeps_old_rows(&mut self, pid: u32, xid: u32, open_for: Duration) {
        let began = self.at.now - open_for;
        let holder = json!({
            "native_id": pid.to_string(), "name": pid.to_string(), "observed_at": self.now(),
            "backend_start": iso(began - Duration::from_secs(60)), "transaction_start": iso(began),
            "query_start": iso(began + Duration::from_secs(1)), "database_oid": DATABASE_OID, "database": DATABASE,
            "native_scope": "database", "data_xmin": xid.to_string(), "data_xmin_age": "20114", "transaction_id": null,
            "transaction_id_age": null, "seconds": format!("{}.000000", open_for.as_secs()),
            "program": "nightly-report", "username": "report", "user_oid": "16390", "host": "10.0.0.9",
            "state": "idle in transaction", "query_id": null,
        });
        self.holders.push(("pg_stat_activity", holder));
    }

    /// A session that adds rows to the table that a subscription fills.
    pub(super) fn writes_to_a_table_of_the_subscription(&mut self, pid: u32) {
        let statement = "INSERT INTO public.orders (id, note) SELECT id, note FROM staging.orders";
        self.writers.push(vec![
            ("kind", some("session")),
            ("pid", some(pid)),
            ("observed", some(self.now())),
            ("tables", some(1)),
            ("names", some(r#"["public.orders"]"#)),
            ("login", some("batch")),
            ("application", some("nightly-import")),
            ("host", some("10.0.0.9")),
            ("started", some(iso(self.at.lasts_from - Duration::from_secs(7_200)))),
            ("began", some(iso(self.at.lasts_from - Duration::from_secs(60)))),
            ("statement", some(statement)),
            ("statement_bytes", some(statement.len())),
            ("statement_cut", some(false)),
        ]);
    }

    /// The subscription first, and then who else writes to its tables. Each row has every column.
    fn shows_writers(&self, asked_about: &[String]) -> Reply {
        const COLUMNS: [&str; 15] = [
            "kind",
            "pid",
            "subscription",
            "enabled",
            "observed",
            "tables",
            "names",
            "login",
            "application",
            "host",
            "started",
            "began",
            "statement",
            "statement_bytes",
            "statement_cut",
        ];
        let counted = self.counters.get("pg_stat_subscription_stats");
        let name = counted.filter(|row| row["subid"].as_str() == asked_about.first().map(String::as_str));
        let itself = vec![
            ("kind", some("asked")),
            ("subscription", name.and_then(|row| row["subname"].as_str()).map(str::to_owned)),
            ("enabled", name.map(|_| "true".to_owned())),
            ("observed", some(self.now())),
            ("tables", some(1)),
            ("names", some(r#"["public.orders"]"#)),
        ];
        let known = [itself].into_iter().chain(self.writers.iter().cloned());
        rows(known.map(|row| {
            let mut row: BTreeMap<_, _> = row.into_iter().collect();
            COLUMNS.iter().map(|name| (*name, row.remove(name).flatten())).collect()
        }))
    }

    /// A session that runs one request after the other. Every look at it finds it waiting. The first poll sees requests of
    /// a second, so its question comes too late. Later each one takes 50 seconds. Polls come once a minute, so a length that
    /// divides a minute would let every poll meet a request at its very end.
    pub(super) fn waits(&mut self, pid: u32, kind: &str, wait: &str) {
        const SHORT_FOR: i64 = 90_000;
        let since = (self.at.now - self.at.lasts_from).num_milliseconds();
        let takes = if since < SHORT_FOR { 1_000 } else { 50_000 };
        let mut session = self.active(pid, Duration::from_millis(since.rem_euclid(takes) as u64));
        super::set(&mut session, "wait_event_type", kind);
        super::set(&mut session, "wait_event", wait);
        self.sessions.push(session);
    }

    /// A session whose client doesn't take the rows of its result. Every look at it finds the same wait.
    pub(super) fn sends_rows(&mut self, pid: u32, runs_for: Duration) {
        let mut session = self.active(pid, runs_for);
        super::set(&mut session, "wait_event_type", "Client");
        super::set(&mut session, "wait_event", "ClientWrite");
        self.sessions.push(session);
    }

    /// A session whose transaction has more subtransactions than its process can list. Whoever meets one of its rows has to
    /// look up the transaction, and the wait for that is `SubtransSLRU`.
    /// https://www.postgresql.org/docs/18/subxacts.html
    pub(super) fn has_many_subtransactions(&mut self, pid: u32) {
        let mut session = self.active(pid, Duration::from_secs(2));
        super::set(&mut session, "transaction_start", iso(self.at.lasts_from - Duration::from_secs(600)));
        super::set(&mut session, "transaction_ms", (self.at.now - self.at.lasts_from).num_milliseconds() + 600_000);
        super::set(&mut session, "application_name", "import");
        self.sessions.push(session);
        self.overflowed = Some(pid);
    }

    /// The runs of a statement that took this part of every hour for so long, both in seconds.
    pub(super) fn counts_calls_for(&mut self, part_of_an_hour: i64, seconds: i64) {
        self.calls += seconds * part_of_an_hour * 2_000 / 3_600;
    }

    /// A session of the database that runs a statement.
    pub(super) fn active(&self, pid: u32, runs_for: Duration) -> Fields {
        let began = iso(self.at.now - runs_for);
        let elapsed = some(runs_for.as_millis());
        vec![
            ("observed_at", some(self.now())),
            ("pid", some(pid)),
            ("backend_start", some(iso(self.at.lasts_from - Duration::from_secs(7_200)))),
            ("query_start", some(&began)),
            ("transaction_start", some(&began)),
            ("database_oid", some(DATABASE_OID)),
            ("database", some(DATABASE)),
            ("backend_type", some("client backend")),
            ("username", some("shop_app")),
            ("application_name", some("orders")),
            ("host", some("10.0.0.7")),
            ("state", some("active")),
            ("wait_event_type", None),
            ("wait_event", None),
            ("elapsed_ms", elapsed.clone()),
            ("transaction_ms", elapsed.clone()),
            ("idle_ms", elapsed),
            ("query_id", some(catalog::QUERY)),
        ]
    }

    /// The answer to one statement, which can name what it asks about. Each is known by a part that no other has.
    pub(super) fn answers(&self, sql: &str, asked_about: &[String]) -> Option<Reply> {
        let has = |part| sql.contains(part);
        let log = LogServer::with(&[("postgresql.json", &self.log)]);
        let log = LogServer { has_function: self.gives_out_its_log, reads_log: self.gives_out_its_log, ..log };
        if let Some(of_the_log) = log.answer(sql).unwrap() {
            return Some(rows_or(&["name", "size", "files", "beginning"], of_the_log));
        }
        let reply = if has(super::SETS_UP_A_SESSION) {
            Reply::Empty
        } else if has("pg_stat_get_activity(pg_catalog.pg_backend_pid())") {
            // Behind a pooler, the process that answers isn't the one of the login. So the collector can't name it.
            let session = json!({
                "backend": {"pid": 910_001, "started": self.now(), "server_started": self.started()},
                "recorded_at": self.now(), "server": null,
            });
            rows([vec![("session", some(session)), ("statement_timeout", some("0")), ("sending_timeout", some("0"))]])
        } else if has("AS pgss_schema") {
            rows([self.metadata(has("NULL::text AS pgss_schema"))])
        } else if has(") native_health ") {
            self.shows_counters(sql)
        } else if has("AS can_read") {
            rows([vec![("can_read", some("t"))]])
        } else if has("FROM pg_catalog.pg_control_system()") {
            rows([vec![
                ("address", some(ADDRESS)),
                ("port", some(PORT)),
                ("system_identifier", some(&self.system)),
                ("observed_at", some(self.now())),
            ]])
        } else if has("JOIN pg_catalog.pg_class c ON c.oid = s.seqrelid") {
            let about_all = [("all_rows", some(1)), self.free_places(), ("shows_locks", some(true))];
            rows([self.sequence.iter().cloned().chain(about_all).collect::<Fields>()])
        } else if has(self.release.last_value) {
            let is_asked = asked_about.first() == self.sequence[0].1.as_ref();
            let told = vec![self.sequence[0].clone(), ("current_value", some(self.told)), self.free_places()];
            rows_or(&["sequence_oid", "current_value", "free_places"], is_asked.then_some(told))
        } else if has("NOT o.readable") {
            // Whether something stayed out of the answer because the login may not read it.
            let hidden = if self.hides_a_sequence { "t" } else { "f" };
            rows([vec![("tables", some("f")), ("filtered", some("f")), ("sequences", some(hidden))]])
        } else if has(") cleanup_holders ") {
            // Its first row has what the statement itself says.
            let mut said = sql.split('\'').skip(1).step_by(2);
            let coverage = vec![
                ("native_source", said.next().map(str::to_owned)),
                ("native_values", said.next().map(str::to_owned)),
            ];
            let holders = self.holders.iter().map(|(view, holder)| shown_by(view, holder));
            rows([coverage].into_iter().chain(holders))
        } else if has("pg_catalog.pg_subscription_rel r WHERE r.srsubid=($1::text[])[1]::oid") {
            self.shows_writers(asked_about)
        } else if has(") native_replication ") {
            let named = |slot: &Value| {
                vec![
                    ("native_source", some("pg_replication_slots")),
                    ("native_id", some(slot["slot_name"].as_str().unwrap())),
                    ("native_values", some(slot)),
                ]
            };
            rows_or(&["native_source", "native_id", "native_values"], self.slots.iter().map(named))
        } else if has("backend_cache AS MATERIALIZED") {
            self.shows_caches(sql)
        } else if has("WHERE pid=") && has("LEFT JOIN LATERAL") {
            self.shows_sessions(vec![], |pid| sql.contains(&format!("WHERE pid={pid} ")))
        } else if has("rows_in_scope") {
            self.shows_sessions(self.sums(), |_| true)
        } else if has("AS query_cut") && has("JOIN pg_catalog.pg_stat_activity a ON a.pid=t.pid") {
            let text = |session: &Fields| [("pid", session[1].1.clone())].into_iter().chain(shown_text()).collect();
            // Three values for each session, and its number is the first of them.
            let is_asked = |one: &&Fields| asked_about.iter().step_by(3).any(|pid| Some(pid) == one[1].1.as_ref());
            rows_or(&["pid", "query", "query_bytes", "query_cut"], self.sessions.iter().filter(is_asked).map(text))
        } else if has("FROM sized a") {
            // The text of a statement that a read counts, if a session runs it at the moment.
            let is_shown = !self.sessions.is_empty() && asked_about.iter().any(|asked| asked == catalog::QUERY);
            let who =
                [("observed_at", some(self.now())), ("query_id", some(catalog::QUERY)), ("user_id", some("16391"))];
            let shown: Fields = who.into_iter().chain(shown_text()).collect();
            let columns: Vec<_> = shown.iter().map(|(column, _)| *column).collect();
            rows_or(&columns, is_shown.then_some(shown))
        } else {
            let of_a_job = || super::jobs::answers(self, sql, asked_about);
            return catalog::answers(self, sql, asked_about).or_else(of_a_job);
        };
        Some(reply)
    }

    /// A read that has nothing to do with statements doesn't ask about their extension.
    fn metadata(&self, without_extension: bool) -> Fields {
        let extension = if without_extension {
            let names = ["pgss_max_entries", "pgss_version", "pgss_schema", "pgss_columns"];
            names.map(|name| (name, None)).into_iter().chain([("pgss_info", some("f"))]).collect()
        } else {
            catalog::extension(self.release)
        };
        let own = vec![
            ("build", some(self.release.build)),
            ("database_oid", some(DATABASE_OID)),
            ("database", some(DATABASE)),
            ("version", some(self.release.version)),
            ("block_bytes", some(8192)),
            ("standby", some("f")),
            ("started_at", some(self.started())),
            ("observed_at", some(self.now())),
            ("counter_member_access", some("t")),
            ("full_visibility", some("t")),
            ("replay_pause_requested_access", some("t")),
            ("replay_pause_state_access", some("t")),
        ];
        own.into_iter().chain(extension).collect()
    }

    fn shows_counters(&self, sql: &str) -> Reply {
        let asked = self.counters.iter().filter(|(view, _)| sql.contains(&format!("SELECT '{view}'::text")));
        let shown = asked.map(|(view, row)| {
            let mut row = row.clone();
            let columns = row.as_object_mut().unwrap();
            let mut add = |added: Value| columns.extend(added.as_object().unwrap().clone());
            match *view {
                "pg_stat_database" => add(json!({
                    "counter_observed_at": self.now(), "native_postmaster_started_at": self.started(),
                    "native_server_version_num": self.release.version, "native_block_bytes": "8192",
                })),
                "pg_stat_database_conflicts" | "pg_stat_subscription_stats" => add(json!({
                    "counter_observed_at": self.now(), "in_recovery": false,
                    "counter_member": {"address": ADDRESS, "port": PORT, "system_identifier": self.system},
                })),
                _ => {}
            }
            (*view, row)
        });
        let memory =
            json!({"name": "Buffer Blocks", "off": "8421504", "size": "134217728", "allocated_size": "134217728"});
        let memory = sql.contains("SELECT 'pg_shmem_allocations'::text").then_some(("pg_shmem_allocations", memory));
        rows(shown.chain(memory).map(|(view, row)| shown_by(view, &row)))
    }

    /// The sums over all sessions, which only the poll asks for. It has them in each row.
    fn sums(&self) -> Fields {
        let count = |counts: fn(&Fields) -> bool| some(self.sessions.iter().filter(|one| counts(one)).count());
        let waits =
            |session: &Fields| session.iter().any(|(name, value)| *name == "wait_event_type" && value.is_some());
        vec![
            ("rows_in_scope", count(|_| true)),
            ("lock_waiting_rows", some(0)),
            ("waiting_rows", some(self.sessions.iter().filter(|one| waits(one)).count())),
            ("running_rows", count(|_| true)),
            ("left_open_rows", some(0)),
            ("last_statement", None),
            ("last_statement_bytes", None),
            ("last_statement_cut", None),
            ("lock_wait_ms", None),
            ("waited_lock", None),
            ("possible_locks", None),
        ]
    }

    fn shows_sessions(&self, sums: Fields, wanted: impl Fn(&str) -> bool) -> Reply {
        let asked = self.sessions.iter().filter(|session| wanted(session[1].1.as_deref().unwrap()));
        let shown: Vec<_> =
            asked.map(|session| session.iter().cloned().chain(sums.clone()).collect::<Fields>()).collect();
        if shown.is_empty() { rows([self.nobody(&sums)]) } else { rows(shown) }
    }

    /// The time of the read stands in a row of its own if it finds nobody.
    fn nobody(&self, more: &[(&'static str, Option<String>)]) -> Fields {
        let columns = self.active(1, Duration::ZERO).into_iter().chain(more.iter().cloned());
        columns.map(|(name, value)| (name, value.filter(|_| name == "observed_at"))).collect()
    }

    fn shows_caches(&self, sql: &str) -> Reply {
        let counted = ["multixact_member", "multixact_offset", "subtransaction"].map(|name| {
            json!({
                "native_name": name, "observed_at": self.now(), "stats_reset": self.started(), "blocks_zeroed": "0",
                "blocks_hit": "91224014", "blocks_read": "40231", "blocks_written": "20114", "blocks_exists": "0",
                "flushes": "311", "truncates": "0",
            })
        });
        // The statement asks for the request that waits and for every session whose list is too short.
        let shown = self.sessions.iter().enumerate().filter_map(|(at, session)| {
            let pid = session[1].1.as_deref().unwrap();
            let is_full = self.overflowed.is_some_and(|full| full.to_string() == pid);
            if !is_full && !sql.contains(&format!("a.pid={pid} ")) {
                return None;
            }
            let cache = [
                ("native_backend_id", some(at + 1)),
                ("native_cached_subxids", some(if is_full { 64 } else { 0 })),
                ("native_overflowed", some(is_full)),
                ("native_slrus", some(json!(counted))),
            ];
            Some(session.iter().cloned().chain(cache).collect::<Fields>())
        });
        rows(shown.collect::<Vec<_>>())
    }
}

/// What a session that runs the one statement shows of it.
fn shown_text() -> [(&'static str, Option<String>); 3] {
    let sql = "SELECT o.id FROM orders o WHERE o.customer_id = 17 FOR UPDATE";
    [("query", some(sql)), ("query_bytes", some(sql.len())), ("query_cut", some(false))]
}

fn sessions_and_blocks(reset: &str) -> Value {
    json!({
        "datid": DATABASE_OID, "datname": DATABASE, "numbackends": 14, "xact_commit": 91_204_331, "xact_rollback": 1_204,
        "blks_read": 310_224, "blks_hit": 812_004_551u64, "tup_returned": 912_004_113u64, "tup_fetched": 410_224_010,
        "tup_inserted": 9_120_441, "tup_updated": 4_120_330, "tup_deleted": 20_114, "conflicts": 0, "temp_files": 12,
        "temp_bytes": 1_204_224, "deadlocks": 0, "checksum_failures": 0, "checksum_last_failure": null,
        "blk_read_time": 0.0, "blk_write_time": 0.0, "session_time": 9_120_441_310.5, "active_time": 310_224_551.25,
        "idle_in_transaction_time": 4_120.5, "sessions": 20_411, "sessions_abandoned": 3, "sessions_fatal": 0,
        "sessions_killed": 0, "parallel_workers_to_launch": 412, "parallel_workers_launched": 412, "stats_reset": reset,
    })
}

/// As `to_jsonb` writes the time of a view: in the zone of the server, which isn't UTC here.
/// https://www.postgresql.org/docs/18/functions-json.html
pub(super) fn in_its_zone(at: ServerTime) -> String {
    (at + Duration::from_secs(7_200)).format("%Y-%m-%dT%H:%M:%S%.6f+02:00").to_string()
}

/// As the statements write a time: in UTC, with microseconds.
pub(super) fn iso(at: ServerTime) -> String {
    at.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string()
}

fn shown_by(view: &str, row: &Value) -> Fields {
    vec![("native_source", some(view)), ("native_values", some(row))]
}

pub(super) fn rows(rows: impl IntoIterator<Item = Fields>) -> Reply {
    rows_or(&[], rows)
}

/// `empty` are the columns of an answer without a row.
pub(super) fn rows_or(empty: &[&'static str], rows: impl IntoIterator<Item = Fields>) -> Reply {
    let mut names = empty.to_vec();
    let mut values = vec![];
    for row in rows {
        names = row.iter().map(|(name, _)| *name).collect();
        values.push(row.into_iter().map(|(_, value)| value).collect());
    }
    Reply::Rows(names, values)
}
