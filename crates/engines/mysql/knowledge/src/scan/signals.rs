//! Supplemental scan signal queries and decoders: digest errors, file I/O latency, unencrypted sessions,
//! column histograms, table triggers/partitions, and permission hint SQL.

use std::collections::HashMap;

use culprit_model::{
    FileKind,
    catalog::{ColumnHistogram, TableStat, TableStorage},
    resources::{FileIo, FileIoContext, FileScope},
    workload::QueryStat,
};

use crate::{
    reads::{Flavor, ScanRow},
    scan::error_label,
};

const PICOS_PER_MS: f64 = 1_000_000_000.0;

pub const PS_GRANT: &str = "GRANT SELECT ON performance_schema.* TO";
pub const SLOW_LOG_GRANT: &str = "GRANT SELECT ON mysql.slow_log TO";
pub const PERMISSION_GRANT_HINT: &str =
    "GRANT PROCESS ON *.* TO <user>; GRANT SELECT ON performance_schema.* TO <user>;";

pub fn statement_permission_hint(performance_schema: bool, grant_target: &str) -> String {
    let grant = if performance_schema { PS_GRANT } else { SLOW_LOG_GRANT };
    format!("{grant} {grant_target};")
}

pub const HISTORY_ERROR_TABLES: [&str; 2] = ["events_statements_history", "events_statements_history_long"];

/// Bind `(database, digest_0, ..., digest_{n-1})`.
pub fn digest_errors_sql(digest_count: usize) -> String {
    let marks = vec!["?"; digest_count].join(", ");
    format!(
        "SELECT DIGEST AS digest, SUM_ERRORS AS errors, SUM_WARNINGS AS warnings
           FROM performance_schema.events_statements_summary_by_digest
          WHERE SCHEMA_NAME = ? AND DIGEST IN ({marks})"
    )
}

/// Bind `(database, digest_0, ..., digest_{n-1})`. `table` must be from [`HISTORY_ERROR_TABLES`].
pub fn history_errors_sql(table: &str, digest_count: usize) -> String {
    debug_assert!(HISTORY_ERROR_TABLES.contains(&table));
    let marks = vec!["?"; digest_count].join(", ");
    format!(
        "SELECT DIGEST AS digest, MYSQL_ERRNO AS code, COUNT(*) AS n FROM performance_schema.{table}
          WHERE CURRENT_SCHEMA = ? AND MYSQL_ERRNO <> 0 AND DIGEST IN ({marks}) GROUP BY DIGEST, MYSQL_ERRNO"
    )
}

pub const FILE_IO_SQL: &str =
    "SELECT FILE_NAME AS file_name, EVENT_NAME AS event_name, COUNT_READ AS read_count, SUM_TIMER_READ AS read_ps,
            SUM_NUMBER_OF_BYTES_READ AS read_bytes, COUNT_WRITE AS write_count, SUM_TIMER_WRITE AS write_ps,
            SUM_NUMBER_OF_BYTES_WRITE AS write_bytes
       FROM performance_schema.file_summary_by_instance
      WHERE COUNT_READ + COUNT_WRITE > 0
      ORDER BY SUM_TIMER_READ + SUM_TIMER_WRITE DESC LIMIT 24";

pub const SERVER_VARIABLE_NAMES: &[&str] = &["read_only", "thread_cache_size"];

/// Bind `(database,)`.
pub const UNENCRYPTED_TCP_SESSIONS_SQL: &str = "SELECT COUNT(*) AS unencrypted_sessions \
       FROM performance_schema.threads AS t \
       JOIN performance_schema.status_by_thread AS s \
         ON s.THREAD_ID = t.THREAD_ID AND s.VARIABLE_NAME = 'Ssl_cipher' \
      WHERE t.TYPE = 'FOREGROUND' \
        AND t.PROCESSLIST_DB = ? \
        AND t.PROCESSLIST_ID <> CONNECTION_ID() \
        AND t.CONNECTION_TYPE = 'TCP/IP' \
        AND (s.VARIABLE_VALUE IS NULL OR s.VARIABLE_VALUE = '')";

/// Bind `(database,)`.
pub const TABLE_TRIGGERS_SQL: &str =
    "SELECT EVENT_OBJECT_TABLE AS table_name, TRIGGER_NAME AS trigger_name, EVENT_MANIPULATION AS event_name
       FROM information_schema.TRIGGERS
      WHERE EVENT_OBJECT_SCHEMA = ?
      ORDER BY EVENT_OBJECT_TABLE, TRIGGER_NAME";

/// Bind `(database,)`.
pub const TABLE_PARTITIONS_SQL: &str = "SELECT TABLE_NAME AS table_name, PARTITION_NAME AS partition_name,
            PARTITION_METHOD AS method, PARTITION_DESCRIPTION AS bound
       FROM information_schema.PARTITIONS
      WHERE TABLE_SCHEMA = ? AND PARTITION_NAME IS NOT NULL
      ORDER BY TABLE_NAME, PARTITION_ORDINAL_POSITION";

/// The kind of file an instrument reads and writes.
pub fn file_kind(event: &str, file: &str) -> FileKind {
    let event = event.to_ascii_lowercase();
    let file = file.to_ascii_lowercase();
    if event.contains("log_file")
        || event.contains("redo")
        || event.ends_with("/binlog")
        || event.ends_with("/relaylog")
        || file.contains("#ib_redo")
        || file.contains("ib_logfile")
    {
        FileKind::Log
    } else if event.contains("temp") || file.contains("ibtmp") || file.contains("#innodb_temp") {
        FileKind::Temp
    } else if event.contains("innodb_data_file") {
        FileKind::Data
    } else {
        FileKind::Other
    }
}

/// The last two path components: enough to recognize `shop/orders.ibd` without the server's directory layout.
pub fn short_path(path: &str) -> String {
    let parts: Vec<&str> = path.split(['/', '\\']).filter(|p| !p.is_empty() && *p != ".").collect();
    parts[parts.len().saturating_sub(2)..].join("/")
}

pub fn decode_file_io(rows: &[impl ScanRow]) -> Vec<FileIo> {
    rows.iter()
        .map(|r| {
            let path = r.string("file_name");
            let reads = r.number("read_count").unwrap_or(0.0);
            let writes = r.number("write_count").unwrap_or(0.0);
            // A zero timer with operations means the instrument isn't timed, not that the disk is instant.
            let timed = |ps: Option<f64>, n: f64| ps.filter(|p| *p > 0.0 || n == 0.0).map(|p| p / PICOS_PER_MS);
            FileIo {
                name_token: None,
                context: FileIoContext::STORAGE,
                name: short_path(&path),
                kind: file_kind(&r.string("event_name"), &path),
                database: None,
                reads,
                read_ms: timed(r.number("read_ps"), reads),
                read_bytes: r.number("read_bytes"),
                writes,
                write_ms: timed(r.number("write_ps"), writes),
                write_bytes: r.number("write_bytes"),
                // performance_schema's file I/O is the whole server's.
                scope: Some(FileScope::Server),
                stats_reset: None,
                queued_read_ms: None,
                queued_write_ms: None,
                logical_size: None,
                maximum_size: None,
                write_operation: None,
            }
        })
        .collect()
}

pub fn record_error_codes(rows: &[impl ScanRow], codes: &mut HashMap<String, HashMap<u32, f64>>) {
    for r in rows {
        if let Some(code) = r.number("code") {
            *codes.entry(r.string("digest")).or_default().entry(code as u32).or_default() +=
                r.number("n").unwrap_or(0.0);
        }
    }
}

pub fn attach_digest_errors(
    queries: &mut [QueryStat],
    summary_rows: &[impl ScanRow],
    codes: &HashMap<String, HashMap<u32, f64>>,
) {
    let counts: HashMap<String, (Option<f64>, Option<f64>)> =
        summary_rows.iter().map(|r| (r.string("digest"), (r.number("errors"), r.number("warnings")))).collect();
    for q in queries.iter_mut() {
        let Some(digest) = q.query_hash.clone() else { continue };
        let Some(&(errors, warnings)) = counts.get(&digest) else { continue };
        let mut costs = q.costs.take().unwrap_or_default();
        costs.failed = errors;
        costs.warnings = warnings;
        costs.top_error = codes.get(&digest).and_then(|by_code| {
            let (code, _) = by_code.iter().max_by(|a, b| a.1.total_cmp(b.1))?;
            Some(error_label(*code))
        });
        q.costs = (!costs.is_empty()).then_some(costs);
    }
}

pub fn histograms_supported(flavor: Flavor, version: &str) -> bool {
    flavor == Flavor::Mariadb
        || version.split('.').next().and_then(|major| major.parse::<u32>().ok()).is_some_and(|major| major >= 8)
}

pub fn decode_histograms(rows: &[impl ScanRow]) -> Vec<ColumnHistogram> {
    rows.iter()
        .map(|row| ColumnHistogram {
            schema: row.string("schema_name"),
            table: row.string("table_name"),
            column: row.string("column_name"),
            kind: row.text("kind"),
            buckets: row.number("buckets"),
        })
        .collect()
}

pub fn attach_table_triggers(rows: &[impl ScanRow], tables: &mut [TableStat]) {
    for r in rows {
        let (table, name, ev) = (r.string("table_name"), r.string("trigger_name"), r.string("event_name"));
        let code = match ev.to_ascii_uppercase().as_str() {
            "INSERT" => "I",
            "UPDATE" => "U",
            "DELETE" => "D",
            _ => "",
        };
        if !name.is_empty()
            && let Some(t) = tables.iter_mut().find(|t| t.name.eq_ignore_ascii_case(&table))
        {
            t.storage.get_or_insert_with(TableStorage::default).options.push(format!("trigger={name}:{code}"));
        }
    }
}

pub fn attach_table_partitions(rows: &[impl ScanRow], tables: &mut [TableStat]) {
    for r in rows {
        let (table, part, method, bound) =
            (r.string("table_name"), r.string("partition_name"), r.string("method"), r.string("bound"));
        if method.to_ascii_uppercase().starts_with("RANGE")
            && !part.is_empty()
            && !bound.is_empty()
            && let Some(t) = tables.iter_mut().find(|t| t.name.eq_ignore_ascii_case(&table))
        {
            t.storage
                .get_or_insert_with(TableStorage::default)
                .options
                .push(format!("partition_bound=VALUES LESS THAN ({bound}):{part}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_are_sorted_by_kind() {
        assert_eq!(file_kind("wait/io/file/innodb/innodb_data_file", "/var/lib/mysql/shop/orders.ibd"), FileKind::Data);
        assert_eq!(
            file_kind("wait/io/file/innodb/innodb_log_file", "/var/lib/mysql/#innodb_redo/#ib_redo9"),
            FileKind::Log
        );
        assert_eq!(
            file_kind("wait/io/file/innodb/innodb_temp_file", "/var/lib/mysql/#innodb_temp/temp_1.ibt"),
            FileKind::Temp
        );
        assert_eq!(file_kind("wait/io/file/innodb/innodb_data_file", "/var/lib/mysql/ibtmp1"), FileKind::Temp);
        assert_eq!(file_kind("wait/io/file/sql/binlog", "/var/lib/mysql/binlog.000002"), FileKind::Log);
        assert_eq!(file_kind("wait/io/file/aria/MAD", "/var/lib/mysql/mysql/db.MAD"), FileKind::Other);
    }

    #[test]
    fn paths_keep_the_last_two_parts() {
        assert_eq!(short_path("/var/lib/mysql/shop/orders.ibd"), "shop/orders.ibd");
        assert_eq!(short_path("./ibdata1"), "ibdata1");
        assert_eq!(short_path("C:\\data\\shop\\orders.ibd"), "shop/orders.ibd");
    }
}
