//! Heap, freeze, WAL and job evidence. Each query keeps its original counter population.

use crate::family::{iso_micros, iso_seconds};
use culprit_model::catalog::options;
use culprit_model::{CountedFrom, Counter, CounterStart, UtcInstant, limits::MAX_RESULT_ROWS};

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
    /// The database's last statistics reset. That of a single table moves it, too.
    pub stats_reset: Option<UtcInstant>,
    /// The oldest use of any table that the statistics still know.
    pub oldest_use: Option<UtcInstant>,
    pub options: Vec<String>,
    pub partition_bound: Option<String>,
    pub triggers: Vec<String>,
    pub last_autovacuum: Option<UtcInstant>,
    pub bloat_bytes: Option<f64>,
}

#[derive(serde::Serialize, serde::Deserialize, ts_rs::TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_postgres_portable::ID)]
pub struct FreezeAge {
    pub subject: String,
    pub age: f64,
    pub freeze_max_age: Option<f64>,
}

impl FreezeAge {
    pub fn decode(row: &impl culprit_protocol::NativeRow) -> Option<Self> {
        let count = |alias| Counter::parse(row.value(alias).flatten()?).ok();
        Some(Self {
            subject: row.value("subject").flatten().filter(|value| !value.is_empty())?.into(),
            age: count("age")?.get() as f64,
            freeze_max_age: count("freeze_max").map(|value| value.get() as f64),
        })
    }
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_postgres_portable::ID)]
pub struct Checkpoints {
    pub timed: Option<Counter>,
    pub requested: Option<Counter>,
    /// When these two began to count: with the server's data, after a crash or when somebody reset them.
    pub reset: Option<UtcInstant>,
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

/// What `ALTER TABLE … SET` stored for the table `c`. PostgreSQL keeps the settings of its TOAST table with that table and
/// without their prefix, so they get it back here.
pub(crate) const OPTIONS_SQL: &str = "array_to_string(c.reloptions || ARRAY(SELECT 'toast.' || o FROM pg_class t, unnest(t.reloptions) AS o WHERE t.oid = c.reltoastrelid), ',')";

/// The scan keeps heap options, partition bounds, triggers and the database reset clock.
pub fn heap_storage_sql(version_num: u32) -> String {
    let new_page = if version_num >= 160_000 { "s.n_tup_newpage_upd" } else { "NULL::float8" };
    let partition_bound = if version_num >= 100_000 {
        "CASE WHEN c.relispartition THEN pg_get_expr(c.relpartbound, c.oid) END"
    } else {
        "NULL::text"
    };
    let scanned = if version_num >= 160_000 { ", s.last_seq_scan, s.last_idx_scan" } else { "" };
    let stats_reset = iso_micros("d.stats_reset");
    let oldest_use = iso_micros(&format!(
        "min(least(s.last_vacuum, s.last_autovacuum, s.last_analyze, s.last_autoanalyze{scanned})) OVER ()"
    ));
    format!(
        "SELECT s.relid::text AS relation_oid, s.schemaname AS schema_name, s.relname AS table_name, s.n_tup_hot_upd AS hot, {new_page} AS new_page,
                (SELECT substring(o FROM 'fillfactor=([0-9]+)')::float8 FROM unnest(c.reloptions) AS o
                  WHERE o LIKE 'fillfactor=%') AS fillfactor,
                CASE WHEN c.reltuples >= 0 THEN c.reltuples::float8 END AS planner_rows,
                {stats_reset} AS stats_reset, {oldest_use} AS oldest_use,
                {OPTIONS_SQL} AS options,
                {partition_bound} AS partition_bound,
                (SELECT string_agg(
                            tg.tgname || ':' ||
                            CASE WHEN (tg.tgtype & 4) <> 0 THEN 'I' ELSE '' END ||
                            CASE WHEN (tg.tgtype & 8) <> 0 THEN 'D' ELSE '' END ||
                            CASE WHEN (tg.tgtype & 16) <> 0 THEN 'U' ELSE '' END,
                            chr(31) ORDER BY tg.tgname)
                   FROM pg_trigger tg
                  WHERE tg.tgrelid = c.oid AND NOT tg.tgisinternal AND tg.tgenabled <> 'D' AND (tg.tgtype & 28) <> 0) AS triggers
           FROM pg_stat_user_tables s JOIN pg_class c ON c.oid = s.relid
           LEFT JOIN pg_stat_database d ON d.datname = current_database()"
    )
}

/// Keep relation overrides and exclude session-local temporary relations. The age of the whole database comes first and then
/// the oldest tables, however many there are.
pub fn freeze_sql() -> String {
    format!(
        "SELECT f.subject, f.age::text AS age, f.freeze_max, f.all_rows
 FROM (SELECT a.*, count(*) OVER () AS all_rows FROM (
 SELECT true AS is_database, current_database() AS subject, mxid_age(datminmxid) AS age,
 current_setting('autovacuum_multixact_freeze_max_age') AS freeze_max
 FROM pg_database WHERE datname = current_database()
 UNION ALL SELECT false, n.nspname || '.' || c.relname, mxid_age(c.relminmxid),
 COALESCE((SELECT split_part(o, '=', 2) FROM unnest(c.reloptions) o WHERE o LIKE 'autovacuum_multixact_freeze_max_age=%'), current_setting('autovacuum_multixact_freeze_max_age'))
 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE c.relkind IN ('r', 'm') AND n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname NOT LIKE 'pg_temp_%'
 ) a ORDER BY a.is_database DESC, a.age DESC LIMIT {MAX_RESULT_ROWS}) f"
    )
}

pub fn wal_sql(version: u32) -> Option<String> {
    (version >= 140_000).then(|| {
        format!(
            "SELECT wal_buffers_full::text AS wal_buffers_full, {} AS stats_reset FROM pg_catalog.pg_stat_wal",
            iso_micros("stats_reset")
        )
    })
}

/// Before PostgreSQL 18 the WAL flush counts and time are still in pg_stat_wal.
pub fn wal_flush_sql(version: u32) -> Option<String> {
    (140_000..180_000).contains(&version).then(|| {
        format!(
            "SELECT wal_sync, wal_sync_time, wal_bytes, {} AS stats_reset FROM pg_stat_wal",
            iso_seconds("stats_reset")
        )
    })
}

/// From PostgreSQL 18, WAL flush timing and exact I/O bytes come from pg_stat_io.
pub fn file_io_sql(version_num: u32) -> String {
    let bytes = if version_num >= 180_000 {
        ("sum(read_bytes)", "sum(write_bytes + extend_bytes)")
    } else {
        ("sum(reads * op_bytes)", "sum((writes + extends) * op_bytes)")
    };

    format!(
        "SELECT object, {reset} AS stats_reset, sum(reads) AS reads, sum(read_time) AS read_ms, {} AS read_bytes,
                    sum(writes + extends) AS writes, sum(write_time + extend_time) AS write_ms, {} AS write_bytes,
                    sum(fsyncs) AS fsyncs, sum(fsync_time) AS fsync_ms
               FROM pg_stat_io GROUP BY object",
        bytes.0,
        bytes.1,
        reset = iso_seconds("min(stats_reset)")
    )
}

pub fn checkpoints_sql(version: u32) -> String {
    let (timed, requested, view) = if version >= 170_000 {
        ("num_timed", "num_requested", "pg_stat_checkpointer")
    } else {
        ("checkpoints_timed", "checkpoints_req", "pg_stat_bgwriter")
    };
    format!(
        "SELECT {timed}::text AS timed, {requested}::text AS requested, {} AS stats_reset FROM pg_catalog.{view}",
        iso_micros("stats_reset")
    )
}

pub const ARCHIVER_SQL: &str = "SELECT archived_count::text,failed_count::text,last_archived_time,last_failed_time,stats_reset FROM pg_catalog.pg_stat_archiver";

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

pub const TRACK_IO_TIMING_SQL: &str = "SELECT current_setting('track_io_timing') = 'on' AS io";

pub fn legacy_file_io_sql() -> String {
    format!(
        "SELECT blks_read, blk_read_time, {} AS stats_reset, current_setting('block_size')::float8 AS bs
           FROM pg_stat_database WHERE datname = current_database()",
        iso_seconds("stats_reset")
    )
}

/// Storage parameters hold no commas; their values are numbers and booleans.
pub(crate) fn storage_options(joined: &str) -> Vec<String> {
    joined.split(',').map(str::trim).filter(|option| !option.is_empty()).map(str::to_owned).collect()
}

pub fn decode_heap_storage(row: &impl culprit_protocol::NativeRow) -> culprit_model::Result<HeapStorage> {
    use crate::row_helpers::{integer, invalid, list, opt_text, text};
    let optional = |alias| row.value(alias).ok_or_else(invalid);
    let count = |alias| optional(alias)?.map(Counter::parse).transpose();
    let real = |alias| {
        optional(alias)?
            .map(|value| value.parse::<f64>().ok().filter(|value| value.is_finite()).ok_or_else(invalid))
            .transpose()
    };
    Ok(HeapStorage {
        relation_oid: u32::try_from(integer(row, "relation_oid")?).map_err(|_| invalid())?,
        schema_name: text(row, "schema_name")?,
        table_name: text(row, "table_name")?,
        hot_updates: count("hot")?,
        new_page_updates: count("new_page")?,
        // The scan's storage enrichment does not establish these maintenance observations.
        dead_rows: None,
        planner_rows: real("planner_rows")?,
        fillfactor: real("fillfactor")?,
        stats_reset: optional("stats_reset")?.map(UtcInstant::parse).transpose()?,
        oldest_use: optional("oldest_use")?.map(UtcInstant::parse).transpose()?,
        options: opt_text(row, "options").as_deref().map(storage_options).unwrap_or_default(),
        partition_bound: opt_text(row, "partition_bound").filter(|value| !value.is_empty()),
        triggers: list(row, "triggers").into_iter().filter(|value| !value.is_empty()).collect(),
        last_autovacuum: None,
        bloat_bytes: None,
    })
}

/// What the storage read adds to a table: how it is stored, and since when it can have been counted at the most.
pub struct TableDetails {
    pub storage: culprit_model::catalog::TableStorage,
    pub counted_from: Option<CountedFrom>,
}

/// PostgreSQL's identifier of a server holds the second in which its data was set up. An upgrade to a new major version
/// sets it up again, and leaves the counters behind.
pub const SET_UP_SQL: &str =
    "SELECT (system_identifier >> 32)::text AS set_up_seconds FROM pg_catalog.pg_control_system()";

pub fn decode_set_up(row: &impl culprit_protocol::NativeRow) -> culprit_model::Result<UtcInstant> {
    let seconds = crate::row_helpers::integer(row, "set_up_seconds")?;
    let millis = i64::try_from(seconds).ok().and_then(|seconds| seconds.checked_mul(1_000));
    UtcInstant::from_millis(millis.ok_or_else(crate::row_helpers::invalid)?)
}

/// What a database says about when it began to count. Each of its tables repeats this.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CounterTraces {
    /// Its last statistics reset. That of a single table moves it, too.
    pub reset: Option<UtcInstant>,
    /// The oldest use that any of its tables still knows.
    pub oldest_use: Option<UtcInstant>,
}

impl CounterTraces {
    /// Since when its counters can have run at the most. PostgreSQL 15 and later has no reset until the first one, and
    /// the counters outlive a clean restart, so the server's uptime says nothing. If any table still knows an older use,
    /// only a single table was reset. Then, and without a reset, they are never older than the server's data.
    pub fn start(&self, set_up: Option<&UtcInstant>) -> Option<CountedFrom> {
        [(self.reset.as_ref(), CounterStart::StatisticsReset), (set_up, CounterStart::ServerSetUp)]
            .into_iter()
            .filter_map(|(at, proof)| Some(CountedFrom { at: at?.clone(), proof }))
            .find(|from| self.oldest_use.as_ref().is_none_or(|used| from.at <= *used))
    }
}

impl HeapStorage {
    pub fn traces(&self) -> CounterTraces {
        CounterTraces { reset: self.stats_reset.clone(), oldest_use: self.oldest_use.clone() }
    }
}

pub fn project_table_storage(
    native: HeapStorage,
    counted_from: Option<&CountedFrom>,
) -> ((String, String), TableDetails) {
    let mut options = native.options;
    if let Some(bound) = native.partition_bound {
        options.push(options::partition_bound(bound));
    }
    options.extend(native.triggers.into_iter().map(options::trigger_definition));
    let storage = culprit_model::catalog::TableStorage {
        hot_updates: native.hot_updates.map(|count| count.get() as f64),
        new_page_updates: native.new_page_updates.map(|count| count.get() as f64),
        fillfactor: Some(native.fillfactor.unwrap_or(100.0)),
        bloat_bytes: None,
        planner_rows: native.planner_rows,
        options,
        partition_expiry: None,
    };
    ((native.schema_name, native.table_name), TableDetails { storage, counted_from: counted_from.cloned() })
}

/// One table's pages, rows, block size, fillfactor and column layouts, keyed by relation name.
type BloatTable = ((String, String), [f64; 4], Vec<Option<ColumnLayout>>);

/// The bloat estimate of every table in the declared bloat read, by (schema, table).
pub fn bloat_estimates(rows: &[impl culprit_protocol::NativeRow]) -> std::collections::HashMap<(String, String), f64> {
    use crate::row_helpers::{number, opt_text, string};
    let mut tables: Vec<BloatTable> = Vec::new();
    for r in rows {
        let key = (string(r, "schema_name"), string(r, "table_name"));
        if tables.last().is_none_or(|t| t.0 != key) {
            let val = |c: &str| number(r, c).unwrap_or(0.0);
            tables.push((key, [val("relpages"), val("reltuples"), val("bs"), val("fillfactor")], Vec::new()));
        }
        let align = match opt_text(r, "typalign").as_deref() {
            Some("d") => 8.0,
            Some("i") => 4.0,
            Some("s") => 2.0,
            _ => 1.0,
        };
        let column = number(r, "avg_width").map(|avg_width| ColumnLayout {
            typlen: number(r, "typlen").unwrap_or(-1.0),
            align,
            avg_width,
            null_frac: number(r, "null_frac").unwrap_or(0.0),
        });
        if let Some(t) = tables.last_mut() {
            t.2.push(column);
        }
    }
    tables
        .into_iter()
        .filter_map(|(key, [pages, rows, block, fill], columns)| {
            Some((key, bloat_bytes(pages, rows, block, fill, &columns)?))
        })
        .collect()
}

pub fn decode_file_io_row(
    r: &impl culprit_protocol::NativeRow,
    timing: bool,
) -> Option<culprit_model::resources::FileIo> {
    use crate::row_helpers::{number, opt_text, string};
    file_io(&string(r, "object"), timing, opt_text(r, "stats_reset"), |name| number(r, name))
}

/// `number` finds a counter by the name that `file_io_sql` gives it.
pub fn file_io(
    object: &str,
    timing: bool,
    stats_reset: Option<String>,
    number: impl Fn(&str) -> Option<f64>,
) -> Option<culprit_model::resources::FileIo> {
    use culprit_model::{
        FileKind,
        resources::{FileIo, FileIoContext, FileScope, FileWriteOperation},
    };
    let (name, kind) = match object {
        "relation" => ("Tables and indexes", FileKind::Data),
        "temp relation" => ("Temporary tables", FileKind::Temp),
        "wal" => ("WAL", FileKind::Log),
        _ => return None,
    };
    // WAL commits wait on fsync; data writes on the write itself.
    let (writes, write_ms) = if kind == FileKind::Log {
        (number("fsyncs").unwrap_or(0.0), number("fsync_ms"))
    } else {
        (number("writes").unwrap_or(0.0), number("write_ms"))
    };
    let reads = number("reads").unwrap_or(0.0);
    if reads + writes <= 0.0 {
        return None;
    }
    let timed = |ms: Option<f64>| if kind == FileKind::Log { ms.filter(|m| *m > 0.0) } else { ms.filter(|_| timing) };
    Some(FileIo {
        context: FileIoContext::STORAGE,
        name: name.into(),
        kind,
        database: None,
        reads,
        read_ms: timed(number("read_ms")),
        read_bytes: number("read_bytes"),
        writes,
        write_ms: timed(write_ms),
        write_bytes: number("write_bytes"),
        scope: Some(FileScope::Server),
        stats_reset,
        queued_read_ms: None,
        queued_write_ms: None,
        logical_size: None,
        maximum_size: None,
        write_operation: (kind == FileKind::Log).then_some(FileWriteOperation::Flush),
    })
}

pub fn decode_legacy_file_io_row(
    r: &impl culprit_protocol::NativeRow,
    timing: bool,
) -> Option<culprit_model::resources::FileIo> {
    use crate::row_helpers::{number, opt_text};
    use culprit_model::{
        FileKind,
        resources::{FileIo, FileIoContext, FileScope},
    };
    let reads = number(r, "blks_read").filter(|n| *n > 0.0)?;
    Some(FileIo {
        context: FileIoContext::STORAGE,
        name: "Tables and indexes".into(),
        kind: FileKind::Data,
        database: None,
        reads,
        read_ms: number(r, "blk_read_time").filter(|_| timing),
        read_bytes: number(r, "bs").map(|bs| bs * reads),
        writes: 0.0,
        write_ms: None,
        write_bytes: None,
        scope: Some(FileScope::Database),
        stats_reset: opt_text(r, "stats_reset"),
        queued_read_ms: None,
        queued_write_ms: None,
        logical_size: None,
        maximum_size: None,
        write_operation: None,
    })
}

pub fn decode_wal_flush_row(r: &impl culprit_protocol::NativeRow) -> Option<culprit_model::resources::FileIo> {
    use crate::row_helpers::{number, opt_text};
    use culprit_model::{
        FileKind,
        resources::{FileIo, FileIoContext, FileScope, FileWriteOperation},
    };
    let syncs = number(r, "wal_sync").filter(|n| *n > 0.0)?;
    Some(FileIo {
        context: FileIoContext::STORAGE,
        name: "WAL".into(),
        kind: FileKind::Log,
        database: None,
        reads: 0.0,
        read_ms: None,
        read_bytes: None,
        writes: syncs,
        write_ms: number(r, "wal_sync_time").filter(|ms| *ms > 0.0),
        write_bytes: number(r, "wal_bytes"),
        scope: Some(FileScope::Server),
        stats_reset: opt_text(r, "stats_reset"),
        queued_read_ms: None,
        queued_write_ms: None,
        logical_size: None,
        maximum_size: None,
        write_operation: Some(FileWriteOperation::Flush),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn column(typlen: f64, align: f64, avg_width: f64) -> Option<ColumnLayout> {
        Some(ColumnLayout { typlen, align, avg_width, null_frac: 0.0 })
    }

    // The false flag: ten (boolean, timestamptz) pairs take 184 bytes a row with their padding, and adding only the
    // widths (113) made a table with no empty space a third empty. Laid out column by column there is none.
    #[test]
    fn bloat_counts_the_padding_before_aligned_columns() {
        let pairs: Vec<Option<ColumnLayout>> =
            (0..10).flat_map(|_| [column(1.0, 1.0, 1.0), column(8.0, 8.0, 8.0)]).collect();
        assert_eq!(bloat_bytes(23_256.0, 1_000_000.0, 8_192.0, 100.0, &pairs), Some(0.0));
        let bloat = bloat_bytes(31_008.0, 1_000_000.0, 8_192.0, 100.0, &pairs).unwrap();
        assert!((bloat / (31_008.0 * 8_192.0) - 0.25).abs() < 0.01, "{bloat}");
        let text = [column(4.0, 4.0, 4.0), column(-1.0, 4.0, 11.0), column(-1.0, 4.0, 11.0)];
        assert!(bloat_bytes(1_280.0, 100_000.0, 8_192.0, 100.0, &text).is_some());
        assert_eq!(bloat_bytes(1_280.0, 100_000.0, 8_192.0, 100.0, &[column(4.0, 4.0, 4.0), None]), None);
    }

    #[test]
    fn heap_and_freeze_queries_keep_native_options_and_counter_populations() {
        let older = heap_storage_sql(150_000);
        assert!(older.contains("NULL::float8 AS new_page") && !older.contains("last_seq_scan"));
        let current = heap_storage_sql(160_000);
        for field in [
            "s.n_tup_newpage_upd",
            "AS stats_reset",
            "AS oldest_use",
            "s.last_seq_scan",
            "c.reloptions",
            "partition_bound",
            "AS triggers",
        ] {
            assert!(current.contains(field), "{field}");
        }
        assert!(freeze_sql().contains("autovacuum_multixact_freeze_max_age=%"));
        assert!(freeze_sql().contains("n.nspname NOT LIKE 'pg_temp_%'"));
    }

    #[test]
    fn a_table_counts_from_the_reset_of_all_or_from_the_day_the_server_was_set_up() {
        use CounterStart::{ServerSetUp, StatisticsReset};
        let at = |day: u32| UtcInstant::parse(&format!("2026-10-{day:02}T12:00:00Z")).unwrap();
        for (reset, used, set_up, expected) in [
            (Some(9), Some(10), Some(1), Some((9, StatisticsReset))),
            (Some(9), None, None, Some((9, StatisticsReset))),
            (Some(9), Some(4), Some(1), Some((1, ServerSetUp))),
            (Some(9), Some(4), None, None),
            (None, Some(4), Some(1), Some((1, ServerSetUp))),
            (None, Some(4), Some(5), None),
            (None, None, None, None),
        ] {
            let traces = CounterTraces { reset: reset.map(at), oldest_use: used.map(at) };
            let from = traces.start(set_up.map(at).as_ref());
            assert_eq!(from, expected.map(|(day, proof)| CountedFrom { at: at(day), proof }), "{reset:?} {used:?}");
        }
    }

    #[test]
    fn checkpoint_counts_follow_the_move_to_the_checkpointer_view_in_version_17() {
        for (version, view, timed, requested) in [
            (160_000, "pg_stat_bgwriter", "checkpoints_timed", "checkpoints_req"),
            (170_000, "pg_stat_checkpointer", "num_timed", "num_requested"),
        ] {
            let query = checkpoints_sql(version);
            assert!(query.contains(&format!("FROM pg_catalog.{view}")));
            assert!(query.contains(&format!("{timed}::text AS timed")));
            assert!(query.contains(&format!("{requested}::text AS requested")));
        }
    }

    #[test]
    fn postgresql_18_gets_wal_flushes_and_bytes_from_io_without_old_wal_columns() {
        let legacy = file_io_sql(170_000);
        assert!(legacy.contains("op_bytes"));
        assert!(wal_flush_sql(170_000).unwrap().contains("wal_sync_time"));
        let current = file_io_sql(180_000);
        assert!(current.contains("sum(write_bytes + extend_bytes)"));
        assert!(current.contains("sum(fsync_time)"));
        assert!(!current.contains("op_bytes"));
        assert!(wal_flush_sql(180_000).is_none());
        assert_eq!(wal_sql(180_000), wal_sql(140_000));
        assert!(wal_sql(180_000).unwrap().contains("stats_reset"), "a count without its time says nothing");
        assert_eq!(wal_sql(130_000), None);
    }
}
