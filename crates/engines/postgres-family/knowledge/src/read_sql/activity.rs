//! Current request clocks and waits from the same activity row.

use super::iso_micros;
use culprit_model::{Counter, UtcInstant};

use culprit_model::{identity::NativeIdentity, plan::digest};

/// Source-owned token bytes shared by PostgreSQL Activity and selected current-request readers.
/// The caller validates native PID and generation facts; no SQL text or query hash establishes this token.
pub fn statement_identity(pid: &str, backend_start: &str, query_start: &str) -> NativeIdentity {
    NativeIdentity::new(digest(format!("{pid}|{backend_start}|{query_start}").as_bytes()))
        .qualified("source", "pg_stat_activity")
        .qualified("basis", "backend-query-start")
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct ActivityRow {
    pub observed_at: UtcInstant,
    pub pid: u32,
    /// An instance actor can be a blocker without owning a database session.
    pub database_oid: Option<u32>,
    pub backend_start: Option<UtcInstant>,
    pub query_start: Option<UtcInstant>,
    pub transaction_start: Option<UtcInstant>,
    pub database: Option<String>,
    pub backend_type: String,
    pub username: Option<String>,
    pub application_name: Option<String>,
    pub host: Option<String>,
    pub state: String,
    pub wait_event_type: Option<String>,
    pub wait_event: Option<String>,
    pub query_id: Option<i64>,
    pub elapsed_ms: Option<Counter>,
    pub transaction_ms: Option<Counter>,
    pub idle_ms: Option<Counter>,
}

impl ActivityRow {
    /// A named wait supplies a sampled observation. Its duration was not measured.
    pub fn lock_wait_observed(&self) -> bool {
        self.wait_event_type.as_deref() == Some("Lock") && self.wait_event.is_some()
    }
}

fn age(start: &str) -> String {
    format!(
        "CASE WHEN {start} IS NOT NULL AND stamp.at>={start} THEN floor(extract(epoch FROM stamp.at-{start})*1000)::text END"
    )
}

pub fn query_for_version(version: u32, limit: usize) -> String {
    query_layout(version >= 140_000, "'client backend'", "", limit)
}

pub fn query_layout(query_id: bool, backend_types: &str, extra_columns: &str, limit: usize) -> String {
    metadata_query(
        query_id,
        extra_columns,
        &format!(
            "SELECT * FROM pg_catalog.pg_stat_activity WHERE pid<>pg_catalog.pg_backend_pid()
             AND datid=(SELECT oid FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database())
             AND backend_type IN ({backend_types})"
        ),
        limit,
        "",
    )
}

pub fn target_query(query_id: bool, pid: u32, backend_types: &str, extra_columns: &str) -> String {
    metadata_query(
        query_id,
        extra_columns,
        &format!(
            "SELECT * FROM pg_catalog.pg_stat_activity WHERE pid={pid} AND pid<>pg_catalog.pg_backend_pid()
             AND datid=(SELECT oid FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database())
             AND backend_type IN ({backend_types})"
        ),
        1,
        "",
    )
}

pub fn metadata_query(query_id: bool, extra_columns: &str, selection: &str, limit: usize, ctes: &str) -> String {
    let limit = super::bounded_rows(u32::try_from(limit).unwrap_or(u32::MAX));
    let query_id = if query_id { "a.query_id::text" } else { "NULL::text" };
    format!(
        "WITH {ctes}stamp AS (SELECT pg_catalog.clock_timestamp() AS at)
        SELECT {} AS observed_at,a.pid::text AS pid,{} AS backend_start,{} AS query_start,{} AS transaction_start,
        a.datid::text AS database_oid,a.datname AS database,a.backend_type,a.usename AS username,a.application_name,
        coalesce(a.client_hostname,pg_catalog.host(a.client_addr)) AS host,coalesce(a.state,a.backend_type) AS state,
        a.wait_event_type,a.wait_event,{} AS elapsed_ms,{} AS transaction_ms,{} AS idle_ms,
        {query_id} AS query_id{extra_columns}
        FROM stamp LEFT JOIN LATERAL ({selection} LIMIT {limit}) a ON true",
        iso_micros("stamp.at"),
        iso_micros("a.backend_start"),
        iso_micros("a.query_start"),
        iso_micros("a.xact_start"),
        age("a.query_start"),
        age("a.xact_start"),
        age("a.state_change")
    )
}
