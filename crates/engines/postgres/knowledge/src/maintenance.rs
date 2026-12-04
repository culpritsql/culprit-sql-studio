//! Heap, freeze, WAL and job evidence. Each query keeps its original counter population.

use culprit_model::{Counter, UtcInstant};

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_postgres_portable::ID)]
pub struct HeapStorage {
    pub relation_oid: u32,
    pub schema_name: String,
    pub table_name: String,
    pub hot_updates: Option<Counter>,
    pub new_page_updates: Option<Counter>,
    pub dead_rows: Option<Counter>,
    pub planner_rows: Option<f64>,
    pub fillfactor: Option<f64>,
    pub last_autovacuum: Option<UtcInstant>,
    pub bloat_bytes: Option<f64>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_postgres_portable::ID)]
pub struct FreezeAge {
    pub subject: String,
    pub xid_age: Option<Counter>,
    pub multixact_age: Option<Counter>,
    pub freeze_max_age: Option<Counter>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_postgres_portable::ID)]
pub struct WalCounters {
    pub stats_reset: Option<UtcInstant>,
    pub wal_bytes: Option<Counter>,
    pub wal_buffers_full: Option<Counter>,
    pub write_ms: Option<f64>,
    pub sync_ms: Option<f64>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_postgres_portable::ID)]
pub struct Checkpoints {
    pub timed: Option<Counter>,
    pub requested: Option<Counter>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_postgres_portable::ID)]
pub struct ArchiveCounters {
    pub archived_count: Option<Counter>,
    pub failed_count: Option<Counter>,
    pub last_archived_time: Option<UtcInstant>,
    pub last_failed_time: Option<UtcInstant>,
    pub stats_reset: Option<UtcInstant>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_postgres_portable::ID)]
pub struct AutovacuumWorker {
    pub pid: u32,
    pub database_oid: u32,
    pub backend_start: UtcInstant,
    pub query_start: Option<UtcInstant>,
    pub wait_event_type: Option<String>,
    pub wait_event: Option<String>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_postgres_portable::ID)]
pub struct CronJob {
    pub jobid: i64,
    pub schedule: String,
    pub active: bool,
}

pub fn heap_storage_sql(version: u32, limit: u32) -> String {
    let new_page = if version >= 160_000 { "s.n_tup_newpage_upd::text" } else { "NULL::text" };
    let limit = crate::bounded_rows(limit);
    format!("SELECT s.relid::text AS relation_oid,s.schemaname AS schema_name,s.relname AS table_name,
        s.n_tup_hot_upd::text AS hot_updates,{new_page} AS new_page_updates,s.n_dead_tup::text AS dead_rows,
        CASE WHEN c.reltuples>=0 THEN c.reltuples::float8 END AS planner_rows,
        (SELECT substring(o FROM 'fillfactor=([0-9]+)')::float8 FROM unnest(c.reloptions) o WHERE o LIKE 'fillfactor=%' LIMIT 1) AS fillfactor,
        s.last_autovacuum,NULL::float8 AS bloat_bytes FROM pg_catalog.pg_stat_user_tables s
        JOIN pg_catalog.pg_class c ON c.oid=s.relid WHERE c.relkind='r' ORDER BY s.relid LIMIT {limit}")
}

pub fn freeze_sql(limit: u32) -> String {
    let limit = crate::bounded_rows(limit);
    format!("SELECT current_database() AS subject,age(datfrozenxid)::text AS xid_age,mxid_age(datminmxid)::text AS multixact_age,
        current_setting('autovacuum_multixact_freeze_max_age',true) AS freeze_max_age
        FROM pg_catalog.pg_database WHERE datname=current_database()
        UNION ALL SELECT quote_ident(n.nspname)||'.'||quote_ident(c.relname),age(c.relfrozenxid)::text,
        mxid_age(c.relminmxid)::text,current_setting('autovacuum_multixact_freeze_max_age',true)
        FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE c.relkind IN ('r','m') AND n.nspname NOT IN ('pg_catalog','information_schema') LIMIT {limit}")
}

pub fn wal_sql(version: u32) -> Option<&'static str> {
    (version >= 140_000).then_some("SELECT stats_reset,wal_bytes::text,wal_buffers_full::text,
        CASE WHEN current_setting('track_wal_io_timing')='on' THEN wal_write_time END AS write_ms,
        CASE WHEN current_setting('track_wal_io_timing')='on' THEN wal_sync_time END AS sync_ms FROM pg_catalog.pg_stat_wal")
}

pub fn checkpoints_sql(version: u32) -> &'static str {
    if version >= 170_000 {
        "SELECT num_timed::text AS timed,num_requested::text AS requested FROM pg_catalog.pg_stat_checkpointer"
    } else {
        "SELECT checkpoints_timed::text AS timed,checkpoints_req::text AS requested FROM pg_catalog.pg_stat_bgwriter"
    }
}

pub const ARCHIVER_SQL: &str = "SELECT archived_count::text,failed_count::text,last_archived_time,last_failed_time,stats_reset FROM pg_catalog.pg_stat_archiver";

pub fn autovacuum_sql(database_oid: u32, limit: u32) -> String {
    let limit = crate::bounded_rows(limit);
    format!("SELECT pid::text,datid::text AS database_oid,backend_start,query_start,wait_event_type,wait_event
        FROM pg_catalog.pg_stat_activity WHERE backend_type='autovacuum worker' AND datid={database_oid} ORDER BY pid LIMIT {limit}")
}

/// Discovery and access to the extension-owned catalog precede construction of this query.
pub fn cron_jobs_sql(extension_schema: &str, limit: u32) -> String {
    let schema = culprit_postgres_portable::PROFILE.grammar().quote_strict(extension_schema);
    let limit = crate::bounded_rows(limit);
    format!(
        "SELECT jobid::text,schedule,active FROM {schema}.job WHERE database=current_database() ORDER BY jobid LIMIT {limit}"
    )
}

/// Requires a complete column population per estimated heap.
pub fn bloat_sql(limit: u32) -> String {
    format!("{BLOAT_SQL} LIMIT {}", crate::bounded_rows(limit))
}

const BLOAT_SQL: &str = "
SELECT n.nspname AS schema_name, c.relname AS table_name, c.relpages::float8 AS relpages,
       c.reltuples::float8 AS reltuples, current_setting('block_size')::float8 AS bs,
       coalesce((SELECT substring(o FROM 'fillfactor=([0-9]+)')::float8 FROM unnest(c.reloptions) AS o
                  WHERE o LIKE 'fillfactor=%'), 100) AS fillfactor,
       ty.typlen::float8 AS typlen, ty.typalign::text AS typalign,
       s.avg_width::float8 AS avg_width, s.null_frac::float8 AS null_frac
  FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
  JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
  JOIN pg_type ty ON ty.oid = a.atttypid
  LEFT JOIN pg_stats s ON s.schemaname = n.nspname AND s.tablename = c.relname AND s.attname = a.attname AND NOT s.inherited
 WHERE c.relkind IN ('r', 'm') AND c.relpages >= 1280 AND c.reltuples > 0
   AND n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname NOT LIKE 'pg\\_toast%'
 ORDER BY n.nspname, c.relname, a.attnum";

/// One column as the bloat estimate lays it out.
#[derive(Debug, Clone, Copy)]
pub struct ColumnLayout {
    /// pg_type.typlen: bytes for a fixed-width type, -1 for a varlena, -2 for a C string.
    pub typlen: f64,
    /// pg_type.typalign in bytes (c 1, s 2, i 4, d 8).
    pub align: f64,
    pub avg_width: f64,
    pub null_frac: f64,
}

/// Heap bytes beyond what the live rows need at the table's fillfactor: the widely used statistics estimate, with each
/// row laid out as PostgreSQL lays it out. Every column starts at its type's alignment, so a boolean followed by a
/// timestamptz takes 16 bytes, not 9 (adding only the widths read badly ordered tables as a third empty). Short
/// varlena values (under 127 bytes) have a one-byte header and aren't aligned. A column that is null in a share of
/// rows takes that share of its room. `None` without statistics for every column.
pub fn bloat_bytes(
    relpages: f64,
    reltuples: f64,
    block: f64,
    fillfactor: f64,
    columns: &[Option<ColumnLayout>],
) -> Option<f64> {
    if columns.is_empty()
        || ![relpages, reltuples, block, fillfactor].into_iter().all(f64::is_finite)
        || relpages < 0.0
        || reltuples < 0.0
        || block <= 24.0
        || !(1.0..=100.0).contains(&fillfactor)
    {
        return None;
    }
    let columns: Vec<ColumnLayout> = columns.iter().copied().collect::<Option<_>>()?;
    if columns.iter().any(|column| {
        !matches!(column.align, 1.0 | 2.0 | 4.0 | 8.0)
            || !column.typlen.is_finite()
            || !column.avg_width.is_finite()
            || column.avg_width < 0.0
            || !(0.0..=1.0).contains(&column.null_frac)
    }) {
        return None;
    }
    let align = |offset: f64, to: f64| (offset / to).ceil() * to;
    let nulls = columns.iter().any(|c| c.null_frac > 0.0);
    let header = 23.0 + if nulls { (columns.len() as f64 / 8.0).ceil() } else { 0.0 };
    let mut offset = align(header, 8.0);
    for c in &columns {
        let present = 1.0 - c.null_frac.clamp(0.0, 1.0);
        let aligned = if c.typlen > 0.0 || c.avg_width >= 127.0 { align(offset, c.align) } else { offset };
        offset += present * (aligned - offset + c.avg_width);
    }
    let row = align(offset, 8.0);
    let per_page = ((block - 24.0) * fillfactor / 100.0 / (4.0 + row)).floor().max(1.0);
    Some(((relpages - (reltuples / per_page).ceil()) * block).max(0.0))
}
