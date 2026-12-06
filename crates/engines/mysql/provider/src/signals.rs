//! Signals beyond time and reads, for MySQL and MariaDB: errors and warnings per statement digest (and the error code
//! recent failed runs raised), file I/O latency (performance_schema), connections opened and threads created, replica
//! status, and column histograms. Lock time per statement is already part of the digest's waits. Neither engine keeps
//! redo bytes per statement or row-lock waits per table. Each read is independent and cheap; a failure becomes a note.
mod connection_outcomes;
mod replication;

use std::collections::HashMap;

use culprit_core::Workload;
use culprit_model::{
    Coverage, FileKind, Result, SnapshotBaseFields,
    catalog::{ColumnHistogram, Setting, TableStat, TableStorage},
    resources::FileIo,
    t,
};
use culprit_mysql_knowledge::scan::{ScanOperations, ScanOriginals, error_label, needs_replica_privilege};
use culprit_protocol::{CollectionTarget, SourceShutdown};
use mysql_async::Value;

use crate::probe::Probe;
use crate::rows::{Rec, query, query_with};
use crate::sources;

const PICOS_PER_MS: f64 = 1_000_000_000.0;

pub(crate) struct Readings {
    operations: ScanOperations,
    replication: Result<replication::Reading>,
    connections: Result<connection_outcomes::Reading>,
    unencrypted_sessions: Option<u64>,
}

impl Readings {
    pub(crate) fn settle(self, base: &mut SnapshotBaseFields, shutdown: SourceShutdown) -> ScanOriginals {
        let (channels, coverage) = replication::settle(self.replication, shutdown);
        super::collect::record_coverage(base, coverage);
        let (connections, coverage) = connection_outcomes::settle(self.connections, shutdown);
        connection_outcomes::replace_coverage(base, coverage);
        if let Some(channels) = &channels
            && let Some(pressure) = &mut base.pressure
        {
            pressure.replicas = channels.replicas();
        }
        ScanOriginals {
            operations: self.operations,
            channels,
            connections,
            unencrypted_sessions: self.unencrypted_sessions,
            ..Default::default()
        }
    }
}

/// Read on the caller's session. Native channel and connection results remain provisional until shutdown.
pub(crate) async fn collect(
    conn: &mut impl crate::read::QueryRead,
    probe: &Probe,
    base: &mut SnapshotBaseFields,
    workload: Option<&mut Workload>,
    target: CollectionTarget,
) -> Readings {
    let mut coverage = Coverage::default();
    let mariadb = probe.version.to_ascii_lowercase().contains("mariadb");
    let (operations, operations_coverage) = crate::operations::collect(conn, probe).await;
    super::collect::record_coverage(base, operations_coverage);
    if probe.performance_schema
        && let Some(workload) = workload
    {
        coverage.read(&sources::QUERY_ERRORS, attach_errors(conn, &probe.database, &mut workload.queries).await);
    }
    let found = histograms(conn, &probe.database, &probe.version, mariadb).await;
    if let Some(found) = coverage.read(&sources::HISTOGRAMS, found) {
        base.histograms = found;
    }
    attach_table_metadata(conn, &probe.database, &mut base.tables).await;
    if probe.performance_schema
        && let Some(files) = coverage.read(&sources::FILE_LATENCY, files(conn).await)
    {
        base.pressure.get_or_insert_default().files = files;
    }
    let unencrypted_sessions =
        if probe.performance_schema { unencrypted_tcp_sessions(conn, &probe.database).await } else { None };
    let connections = connection_outcomes::read(conn, target).await;
    // What replication and connection advice depend on: whether this server takes writes, and its thread cache.
    let variables =
        coverage.read(&sources::SERVER_VARIABLES, server_variables(conn).await).unwrap_or_else(HashMap::new);
    // Product/version-specific monitoring privilege; only relevant when replication is configured.
    let mut replicas = replication::read(conn, probe.flavor, &probe.version).await;
    if let Ok(reading) = &mut replicas
        && let Some(error) = reading.error.take()
    {
        let error = if error.code == culprit_core::ErrorCode::PermissionDenied && error.detail.is_none() {
            let message = needs_replica_privilege(&error.message, mariadb, &probe.version);
            error.with_message(message)
        } else {
            error
        };
        reading.error = Some(error);
    }
    if let Some(value) = variables.get("thread_cache_size")
        && !base.settings.iter().any(|setting| setting.name.eq_ignore_ascii_case("thread_cache_size"))
    {
        base.settings.push(Setting {
            name: "thread_cache_size".into(),
            value: value.clone(),
            default_value: None,
            scope: "server".into(),
        });
    }
    super::collect::record_coverage(base, coverage);
    Readings { operations, replication: replicas, connections, unencrypted_sessions }
}

// ── per statement ──────────────────────────────────────────────────────────────────────────────────

async fn attach_errors(
    conn: &mut impl crate::read::QueryRead,
    database: &str,
    queries: &mut [culprit_core::QueryStat],
) -> culprit_core::Result<()> {
    let digests: Vec<String> = queries.iter().filter_map(|q| q.query_hash.clone()).collect();
    if digests.is_empty() {
        return Ok(());
    }
    let marks = vec!["?"; digests.len()].join(", ");
    let params = || {
        let mut p = vec![Value::from(database.to_string())];
        p.extend(digests.iter().cloned().map(Value::from));
        p
    };
    let rows = query_with(
        conn,
        &format!(
            "SELECT DIGEST AS digest, SUM_ERRORS AS errors, SUM_WARNINGS AS warnings
               FROM performance_schema.events_statements_summary_by_digest
              WHERE SCHEMA_NAME = ? AND DIGEST IN ({marks})"
        ),
        params(),
    )
    .await?;
    let counts: HashMap<String, Rec> = rows.into_iter().map(|r| (r.string("digest"), r)).collect();

    // The recent-statement tables keep each failed run's error code: enough to name what failed.
    let mut codes: HashMap<String, HashMap<u32, f64>> = HashMap::new();
    for table in ["events_statements_history", "events_statements_history_long"] {
        let sql = format!(
            "SELECT DIGEST AS digest, MYSQL_ERRNO AS code, COUNT(*) AS n FROM performance_schema.{table}
              WHERE CURRENT_SCHEMA = ? AND MYSQL_ERRNO <> 0 AND DIGEST IN ({marks}) GROUP BY DIGEST, MYSQL_ERRNO"
        );
        if let Ok(rows) = query_with(conn, &sql, params()).await {
            for r in rows {
                if let Some(code) = r.number("code") {
                    *codes.entry(r.string("digest")).or_default().entry(code as u32).or_default() +=
                        r.number("n").unwrap_or(0.0);
                }
            }
        }
    }
    for q in queries.iter_mut() {
        let Some(digest) = q.query_hash.clone() else { continue };
        let Some(r) = counts.get(&digest) else { continue };
        let mut costs = q.costs.take().unwrap_or_default();
        costs.failed = r.number("errors");
        costs.warnings = r.number("warnings");
        costs.top_error = codes.get(&digest).and_then(|by_code| {
            let (code, _) = by_code.iter().max_by(|a, b| a.1.total_cmp(b.1))?;
            Some(error_label(*code))
        });
        q.costs = (!costs.is_empty()).then_some(costs);
    }
    Ok(())
}

// ── per server ─────────────────────────────────────────────────────────────────────────────────────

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

/// Read and write time per file since startup, for the 24 files that took the most time.
async fn files(conn: &mut impl crate::read::QueryRead) -> culprit_core::Result<Vec<FileIo>> {
    let rows = query(
        conn,
        "SELECT FILE_NAME AS file_name, EVENT_NAME AS event_name, COUNT_READ AS read_count, SUM_TIMER_READ AS read_ps,
                SUM_NUMBER_OF_BYTES_READ AS read_bytes, COUNT_WRITE AS write_count, SUM_TIMER_WRITE AS write_ps,
                SUM_NUMBER_OF_BYTES_WRITE AS write_bytes
           FROM performance_schema.file_summary_by_instance
          WHERE COUNT_READ + COUNT_WRITE > 0
          ORDER BY SUM_TIMER_READ + SUM_TIMER_WRITE DESC LIMIT 24",
    )
    .await?;
    Ok(rows
        .iter()
        .map(|r| {
            let path = r.string("file_name");
            let reads = r.number("read_count").unwrap_or(0.0);
            let writes = r.number("write_count").unwrap_or(0.0);
            // A zero timer with operations means the instrument isn't timed, not that the disk is instant.
            let timed = |ps: Option<f64>, n: f64| ps.filter(|p| *p > 0.0 || n == 0.0).map(|p| p / PICOS_PER_MS);
            FileIo {
                name_token: None,
                context: culprit_core::FileIoContext::STORAGE,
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
                scope: Some(culprit_core::FileScope::Server),
                stats_reset: None,
                queued_read_ms: None,
                queued_write_ms: None,
                logical_size: None,
                maximum_size: None,
                write_operation: None,
            }
        })
        .collect())
}

async fn server_variables(conn: &mut impl crate::read::QueryRead) -> culprit_core::Result<HashMap<String, String>> {
    let rows = query(conn, "SHOW GLOBAL VARIABLES WHERE Variable_name IN ('read_only', 'thread_cache_size')").await?;
    Ok(rows.iter().filter_map(|r| Some((r.string("variable_name").to_ascii_lowercase(), r.text("value")?))).collect())
}

async fn unencrypted_tcp_sessions(conn: &mut impl crate::read::QueryRead, database: &str) -> Option<u64> {
    let rows = query_with(
        conn,
        "SELECT COUNT(*) AS unencrypted_sessions \
           FROM performance_schema.threads AS t \
           JOIN performance_schema.status_by_thread AS s \
             ON s.THREAD_ID = t.THREAD_ID AND s.VARIABLE_NAME = 'Ssl_cipher' \
          WHERE t.TYPE = 'FOREGROUND' \
            AND t.PROCESSLIST_DB = ? \
            AND t.PROCESSLIST_ID <> CONNECTION_ID() \
            AND t.CONNECTION_TYPE = 'TCP/IP' \
            AND (s.VARIABLE_VALUE IS NULL OR s.VARIABLE_VALUE = '')",
        vec![Value::from(database.to_string())],
    )
    .await
    .ok()?;
    rows.first()?.unsigned("unencrypted_sessions").ok().flatten()
}

/// One row of SHOW REPLICA STATUS, as far as replica-lag reads it.
/// Column histograms in this database: MySQL 8's COLUMN_STATISTICS, MariaDB's mysql.column_stats. `None` on MySQL 5.7,
/// which has none. On MariaDB every column with statistics counts, histogram or not (`kind` None): its minimum, maximum
/// and average frequency already keep the optimizer from assuming a condition keeps every row (before 10.4,
/// histogram_size = 0 collects them without a histogram).
async fn histograms(
    conn: &mut impl crate::read::QueryRead,
    database: &str,
    version: &str,
    mariadb: bool,
) -> culprit_core::Result<Option<Vec<ColumnHistogram>>> {
    if !mariadb && version.split('.').next().and_then(|major| major.parse::<u32>().ok()).is_none_or(|major| major < 8) {
        return Ok(None);
    }
    let flavor = if mariadb { crate::connect::Flavor::Mariadb } else { crate::connect::Flavor::Mysql };
    let rows =
        query_with(conn, &crate::native::catalog::histogram_query(flavor), vec![Value::from(database.to_string())])
            .await?;
    Ok(Some(
        rows.iter()
            .map(|row| ColumnHistogram {
                schema: row.string("schema_name"),
                table: row.string("table_name"),
                column: row.string("column_name"),
                kind: row.text("kind"),
                buckets: row.number("buckets"),
            })
            .collect(),
    ))
}

async fn attach_table_metadata(conn: &mut impl crate::read::QueryRead, database: &str, tables: &mut [TableStat]) {
    if let Ok(rows) = query_with(
        conn,
        "SELECT EVENT_OBJECT_TABLE AS table_name, TRIGGER_NAME AS trigger_name, EVENT_MANIPULATION AS event_name
           FROM information_schema.TRIGGERS
          WHERE EVENT_OBJECT_SCHEMA = ?
          ORDER BY EVENT_OBJECT_TABLE, TRIGGER_NAME",
        vec![Value::from(database.to_string())],
    )
    .await
    {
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
    if let Ok(rows) = query_with(
        conn,
        "SELECT TABLE_NAME AS table_name, PARTITION_NAME AS partition_name,
                PARTITION_METHOD AS method, PARTITION_DESCRIPTION AS bound
           FROM information_schema.PARTITIONS
          WHERE TABLE_SCHEMA = ? AND PARTITION_NAME IS NOT NULL
          ORDER BY TABLE_NAME, PARTITION_ORDINAL_POSITION",
        vec![Value::from(database.to_string())],
    )
    .await
    {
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
