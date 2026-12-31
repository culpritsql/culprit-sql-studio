//! Statement populations remain independent across a reset, a native histogram read and a slow-log sample.

use std::collections::{BTreeMap, BTreeSet};

use culprit_model::{
    Counter, EngineOwners, Result, UtcInstant, catalog_key,
    error::{SourceRefusal, SwitchOn},
    workload::{
        DistributionPopulation, MAX_RUNTIME_HISTOGRAM_BUCKETS, RuntimeDistribution, RuntimeDistributionIssue,
        RuntimeDistributionOrigin, RuntimeDuration, RuntimeHistogramBucket, RuntimeQuantile,
    },
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    digest_history::{DigestList, TOOK},
    invalid, label, server_clock,
};

pub const SUMMARY: &str = "performance_schema.events_statements_summary_by_digest";
/// MySQL 8.0 can expose several slots for one digest when sessions first execute it concurrently.
/// Only the slot with calls is evidence. Use the same population before ranking, paging or taking a sample.
pub(crate) const EXECUTED_DIGEST: &str = "SCHEMA_NAME=CAST(? AS BINARY) AND DIGEST IS NOT NULL AND COUNT_STAR>0";
pub const HISTOGRAM: &str = "performance_schema.events_statements_histogram_by_digest";
pub const SLOW_LOG: &str = "slow query log";
pub const MAX_DIGESTS: usize = 128;
pub const MAX_TOTAL_BINS: usize = 4_096;
pub const MAX_SLOW_LOG_ROWS: usize = 10_000;
pub const CREATED_TABLES: &str = "SUM_CREATED_TMP_TABLES";
pub const DISK_TABLES: &str = "SUM_CREATED_TMP_DISK_TABLES";
pub const SORT_MERGE_PASSES: &str = "SUM_SORT_MERGE_PASSES";
const TEMPORARY_COLUMNS: [&str; 3] = [CREATED_TABLES, DISK_TABLES, SORT_MERGE_PASSES];
const OUTCOME_COLUMNS: [&str; 2] = ["SUM_ERRORS", "SUM_WARNINGS"];
const COUNTER_COLUMNS: [&str; 12] = [
    "COUNT_STAR",
    "SUM_TIMER_WAIT",
    "SUM_CPU_TIME",
    "SUM_ROWS_SENT",
    "SUM_LOCK_TIME",
    "SUM_ROWS_EXAMINED",
    "SUM_ROWS_AFFECTED",
    "SUM_SELECT_FULL_JOIN",
    "SUM_SELECT_SCAN",
    "SUM_SORT_ROWS",
    "SUM_NO_INDEX_USED",
    "SUM_NO_GOOD_INDEX_USED",
];
const QUANTILE_COLUMNS: [&str; 2] = ["QUANTILE_95", "QUANTILE_99"];

/// Every digest column that a retained read can use.
pub(crate) fn known_digest_columns() -> BTreeSet<String> {
    ["SCHEMA_NAME", "DIGEST", "DIGEST_TEXT", "FIRST_SEEN"]
        .into_iter()
        .chain(COUNTER_COLUMNS)
        .chain(OUTCOME_COLUMNS)
        .chain(TEMPORARY_COLUMNS)
        .chain(QUANTILE_COLUMNS)
        .map(Into::into)
        .collect()
}

/// Fixed projection columns only. The driver binds the database. A missing optional column stays NULL.
pub fn digest_query(available: &BTreeSet<String>) -> String {
    let optional =
        |column: &str| if available.contains(column) { column.to_owned() } else { format!("NULL AS {column}") };
    let [p95, p99] = summary_projection(available);
    format!(
        "/* culprit */ SELECT DIGEST AS digest, SCHEMA_NAME AS schema_name, DIGEST_TEXT AS digest_text, COUNT_STAR AS calls, SUM_TIMER_WAIT AS total_ps,
                MAX_TIMER_WAIT AS max_ps, MIN_TIMER_WAIT AS min_ps, SUM_ROWS_SENT AS rows_sent, SUM_ROWS_EXAMINED AS rows_examined,
                {temporary}, SUM_NO_INDEX_USED AS no_index, {lock}, {outcomes},
                {cpu}, {sample}, {p95}, {p99}, {affected},
                DATE_FORMAT(FIRST_SEEN, '%Y-%m-%dT%H:%i:%sZ') AS first_seen,
                DATE_FORMAT(LAST_SEEN, '%Y-%m-%dT%H:%i:%sZ') AS last_seen,
                DATE_FORMAT(UTC_TIMESTAMP(6),'%Y-%m-%dT%H:%i:%s.%fZ') AS observed_at
           FROM {SUMMARY}
          WHERE {EXECUTED_DIGEST} AND DIGEST_TEXT NOT LIKE 'EXPLAIN %'
            AND DIGEST_TEXT NOT LIKE 'ANALYZE FORMAT%' AND DIGEST_TEXT NOT LIKE 'SHOW ANALYZE%'
            AND DIGEST_TEXT NOT LIKE 'SHOW EXPLAIN%' AND DIGEST_TEXT NOT LIKE 'SELECT @@%'",
        cpu = optional("SUM_CPU_TIME"),
        sample = optional("QUERY_SAMPLE_TEXT"),
        p95 = p95,
        p99 = p99,
        affected = optional("SUM_ROWS_AFFECTED"),
        lock = optional("SUM_LOCK_TIME"),
        temporary = temporary_projection(available),
        outcomes = outcome_projection(available),
    )
}
pub fn temporary_projection(columns: &BTreeSet<String>) -> String {
    nullable_projection(columns, &TEMPORARY_COLUMNS)
}

pub fn outcome_projection(columns: &BTreeSet<String>) -> String {
    nullable_projection(columns, &OUTCOME_COLUMNS)
}

fn nullable_projection(columns: &BTreeSet<String>, names: &[&str]) -> String {
    names
        .iter()
        .map(|&name| if columns.contains(name) { name.to_owned() } else { format!("NULL AS {name}") })
        .collect::<Vec<_>>()
        .join(",")
}

fn ms_of(column: &str) -> String {
    format!(
        "(HOUR({column}) * 3600 + MINUTE({column}) * 60 + SECOND({column}) + MICROSECOND({column}) / 1000000) * 1000"
    )
}

/// Bind database, lower clock and, if present, upper clock in that order. The SQL never contains captured text.
pub fn slow_log_query(flavor: crate::reads::Flavor, upper_bound: bool, max_rows: u32) -> String {
    let limit = (max_rows as usize).min(MAX_SLOW_LOG_ROWS);
    let bound = server_clock::as_logged("?");
    format!(
        "/* culprit */ SELECT DATE_FORMAT({utc}, '%Y-%m-%dT%H:%i:%sZ') AS at, UNIX_TIMESTAMP({utc}) AS epoch,
                {query} AS ms, {lock} AS lock_ms, rows_sent, rows_examined, CONVERT(sql_text USING utf8mb4) AS sql_text
           FROM mysql.slow_log
          WHERE {database} = CAST(? AS BINARY) AND start_time >= {bound} {until}
          ORDER BY start_time DESC LIMIT {limit}",
        database = crate::names::typed(flavor, "db"),
        utc = server_clock::logged_utc("start_time"),
        query = ms_of("query_time"),
        lock = ms_of("lock_time"),
        until = if upper_bound { format!("AND start_time < {bound}") } else { String::new() },
    )
}

pub fn summary_projection(columns: &BTreeSet<String>) -> [String; 2] {
    QUANTILE_COLUMNS.map(|column| if columns.contains(column) { column.into() } else { format!("NULL AS {column}") })
}

pub const DIGEST_COLUMNS_QUERY: &str = "/* culprit */ SELECT COLUMN_NAME AS name FROM information_schema.COLUMNS
    WHERE TABLE_SCHEMA='performance_schema' AND TABLE_NAME='events_statements_summary_by_digest'";

pub const STATEMENT_CONSUMERS_SQL: &str =
    "SELECT NAME AS name, ENABLED AS enabled FROM performance_schema.setup_consumers
      WHERE NAME IN ('global_instrumentation','thread_instrumentation','statements_digest','events_statements_cpu')";

pub const DISABLED_STATEMENT_CONSUMERS_SQL: &str = "SELECT NAME AS name FROM performance_schema.setup_consumers
      WHERE NAME IN ('events_statements_current', 'events_statements_history_long') AND ENABLED = 'NO'";

pub const SAMPLE_HISTORY_TABLES: [&str; 3] =
    ["events_statements_history_long", "events_statements_history", "events_statements_current"];

/// Bind `(database, digest_0, ..., digest_{n-1})`. `table` must be from [`SAMPLE_HISTORY_TABLES`].
pub fn sample_history_sql(table: &str, digest_count: usize) -> String {
    debug_assert!(SAMPLE_HISTORY_TABLES.contains(&table));
    let marks = vec!["?"; digest_count].join(", ");
    format!(
        "SELECT DIGEST AS digest, SQL_TEXT AS sql_text FROM performance_schema.{table}
          WHERE CURRENT_SCHEMA = CAST(? AS BINARY) AND DIGEST IN ({marks}) AND SQL_TEXT IS NOT NULL
          ORDER BY TIMER_START DESC"
    )
}

pub struct StatementConsumers {
    pub cpu_enabled: bool,
    pub digest_enabled: bool,
}

/// Without [`StatementConsumers::digest_enabled`] the server counts no statement.
pub fn statements_not_counted() -> SourceRefusal {
    SourceRefusal::switched_off_until(
        "global_instrumentation, thread_instrumentation, statements_digest (performance_schema.setup_consumers)",
        SwitchOn::new(
            catalog_key!("provider.mysql.switched_off.statement_counts"),
            Some(
                "UPDATE performance_schema.setup_consumers SET ENABLED='YES' WHERE NAME IN ('global_instrumentation', \
                 'thread_instrumentation', 'statements_digest');",
            ),
            "performance_schema_consumer_statements_digest=ON",
        ),
    )
}

pub fn decode_statement_consumers(rows: &[impl crate::reads::NativeEvidenceRow]) -> Result<StatementConsumers> {
    let mut enabled = BTreeSet::new();
    for row in rows {
        let name = crate::reads::row_text(row, "name")?;
        if crate::reads::row_enabled(row, "enabled")? {
            enabled.insert(name);
        }
    }
    Ok(StatementConsumers {
        cpu_enabled: enabled.contains("events_statements_cpu"),
        digest_enabled: ["global_instrumentation", "thread_instrumentation", "statements_digest"]
            .iter()
            .all(|name| enabled.contains(*name)),
    })
}

/// What tells an entry from the others, and its SQL if it isn't longer than this. The server has put a mark in place of each
/// value. Its column with a sample of the statement has the values, so nobody reads that one here.
fn definition_columns(available: &BTreeSet<String>, sql_limit: usize) -> String {
    let mut columns = vec![
        "DIGEST AS digest".to_owned(),
        "SCHEMA_NAME AS schema_name".into(),
        "DATE_FORMAT(UTC_TIMESTAMP(6),'%Y-%m-%dT%H:%i:%s.%fZ') AS observed_at".into(),
    ];
    if available.contains("FIRST_SEEN") {
        // UNIX_TIMESTAMP reads the native TIMESTAMP independent of the session's display zone.
        columns.push("CAST(UNIX_TIMESTAMP(FIRST_SEEN) * 1000000 AS UNSIGNED) AS first_seen_us".into());
    }
    columns
        .push(format!("CASE WHEN OCTET_LENGTH(DIGEST_TEXT)<={sql_limit} THEN DIGEST_TEXT ELSE NULL END AS sql_text"));
    columns.push("OCTET_LENGTH(DIGEST_TEXT) AS source_text_bytes".into());
    columns.join(",")
}

pub(crate) fn statement_definitions_query(
    available: &BTreeSet<String>,
    list: &DigestList,
    max_rows: u32,
    sql_limit: usize,
) -> String {
    let (columns, list) = (definition_columns(available, sql_limit), list.clause(available, max_rows));
    format!("SELECT {columns} FROM {SUMMARY} WHERE {EXECUTED_DIGEST}{list}")
}

/// Bind the schema, then this many digests.
pub(crate) fn statement_texts_query(available: &BTreeSet<String>, digests: usize, sql_limit: usize) -> String {
    let (columns, marks) = (definition_columns(available, sql_limit), vec!["?"; digests].join(","));
    format!(
        "/* culprit */ SELECT {columns},CAST(GREATEST({TOOK},0) AS UNSIGNED) AS took_us FROM {SUMMARY} \
         WHERE {EXECUTED_DIGEST} AND DIGEST IN ({marks}) LIMIT {digests}"
    )
}

/// Caller must have validated `statement` as a single statement for the engine grammar.
pub fn explain_estimated_sql(statement: &str) -> String {
    format!("EXPLAIN FORMAT=JSON {statement}")
}

/// Caller must have validated `statement` as a single read-only statement for the engine grammar.
pub fn explain_analyze_sql(flavor: crate::reads::Flavor, statement: &str) -> String {
    match flavor {
        crate::reads::Flavor::Mysql => format!("EXPLAIN ANALYZE {statement}"),
        crate::reads::Flavor::Mariadb => format!("ANALYZE FORMAT=JSON {statement}"),
    }
}

/// Culprit's own statements, plans, and the driver handshakes nobody can act on.
pub fn slow_log_ignored(sql: &str, tag: &str) -> bool {
    let head = sql.trim_start().to_ascii_uppercase();
    sql.contains(tag)
        || head.starts_with("EXPLAIN ")
        || head.starts_with("ANALYZE FORMAT")
        || head.starts_with("SHOW ")
        || head.starts_with("SELECT @@")
        || head.starts_with("SET ")
}

/// `consumers_off`: `None` where the server didn't say whether it keeps the texts of statements.
pub fn no_plans_words(
    flavor: crate::reads::Flavor,
    sample_text: bool,
    consumers_off: Option<bool>,
) -> (culprit_model::i18n::Message, Option<culprit_model::i18n::Message>) {
    use culprit_model::i18n::MessageValue;
    if !sample_text && consumers_off == Some(true) {
        // MySQL 8.0 keeps a sample statement per digest; MariaDB never does.
        let why = match flavor {
            crate::reads::Flavor::Mariadb => culprit_model::message!("provider.mysql.plans.no_text.mariadb"),
            crate::reads::Flavor::Mysql => culprit_model::message!("provider.mysql.plans.no_text.mysql"),
        };
        return (
            why,
            Some(culprit_model::message!(
                "provider.mysql.plans.no_text_fix",
                sql = MessageValue::word(
                    "UPDATE performance_schema.setup_consumers SET ENABLED = 'YES' WHERE NAME IN \
                     ('events_statements_current', 'events_statements_history_long');"
                ),
                config = culprit_model::message!(
                    "common.list.pair",
                    first = MessageValue::word("performance_schema_consumer_events_statements_current = ON"),
                    last = MessageValue::word("performance_schema_consumer_events_statements_history_long = ON")
                )
            )),
        );
    }
    let why = if !sample_text && consumers_off.is_none() {
        culprit_model::message!("provider.mysql.plans.none_planned_unknown")
    } else {
        culprit_model::message!("provider.mysql.plans.none_planned")
    };
    (
        why,
        (!sample_text).then(|| {
            culprit_model::message!(
                "provider.mysql.plans.history_only_hint",
                server = flavor.name(),
                sql = MessageValue::word("SET GLOBAL slow_query_log = ON, GLOBAL log_output = 'FILE,TABLE';")
            )
        }),
    )
}

/// Qualified retained counters use a separate query from the interactive digest/sample reader. The server has read all of
/// its rows before it sends the first one, so they are from one moment however slowly somebody takes them.
pub(crate) fn statement_counters_query(
    available: &BTreeSet<String>,
    cpu_enabled: bool,
    list: &DigestList,
    max_rows: u32,
) -> Result<String> {
    let required = ["SCHEMA_NAME", "DIGEST", "DIGEST_TEXT", "COUNT_STAR", "SUM_TIMER_WAIT"];
    if max_rows == 0 || !required.iter().all(|column| available.contains(*column)) {
        return Err(invalid());
    }
    let took = format!("CAST(GREATEST({TOOK},0) AS UNSIGNED) AS took_us");
    let mut columns = vec![
        "DIGEST AS digest",
        "SCHEMA_NAME AS schema_name",
        "DATE_FORMAT(UTC_TIMESTAMP(6),'%Y-%m-%dT%H:%i:%s.%fZ') AS observed_at",
        took.as_str(),
    ];
    if available.contains("FIRST_SEEN") {
        columns.push("CAST(UNIX_TIMESTAMP(FIRST_SEEN) * 1000000 AS UNSIGNED) AS first_seen_us");
    }
    columns.extend(
        COUNTER_COLUMNS
            .into_iter()
            .chain(OUTCOME_COLUMNS)
            .chain(TEMPORARY_COLUMNS)
            .filter(|column| available.contains(*column) && (*column != "SUM_CPU_TIME" || cpu_enabled)),
    );
    Ok(format!(
        "/* culprit */ SELECT SQL_BUFFER_RESULT {} FROM {SUMMARY} WHERE {EXECUTED_DIGEST}{}",
        columns.join(","),
        list.clause(available, max_rows)
    ))
}

/// The host binds a database and these exact digests in their input order; a sentinel row detects truncation.
pub fn histogram_query(digests: &[String], max_bins: usize) -> Result<String> {
    if digests.is_empty()
        || digests.len() > MAX_DIGESTS
        || !(1..=MAX_TOTAL_BINS).contains(&max_bins)
        || digests.iter().any(|digest| !native_digest(digest))
        || digests.iter().collect::<BTreeSet<_>>().len() != digests.len()
    {
        return Err(invalid());
    }
    Ok(histogram_template(digests.len(), max_bins))
}

pub(crate) fn histogram_template(digests: usize, max_bins: usize) -> String {
    let marks = vec!["?"; digests].join(",");
    format!(
        "/* culprit */ SELECT DIGEST AS digest, SCHEMA_NAME AS schema_name,
            DATE_FORMAT(UTC_TIMESTAMP(6),'%Y-%m-%dT%H:%i:%s.%fZ') AS observed_at,
            BUCKET_TIMER_LOW AS low_ps, BUCKET_TIMER_HIGH AS high_ps, COUNT_BUCKET AS runs
         FROM {HISTOGRAM} WHERE SCHEMA_NAME=CAST(? AS BINARY) AND DIGEST IN ({marks}) AND COUNT_BUCKET>0
         ORDER BY DIGEST, BUCKET_NUMBER LIMIT {}",
        max_bins + 1
    )
}

pub fn summary_query(columns: &BTreeSet<String>, max_digests: usize) -> Result<String> {
    if !(1..=MAX_DIGESTS).contains(&max_digests) {
        return Err(invalid());
    }
    let quantiles = summary_projection(columns).join(",");
    Ok(format!(
        "/* culprit */ SELECT DIGEST AS digest, SCHEMA_NAME AS schema_name,
            DATE_FORMAT(UTC_TIMESTAMP(6),'%Y-%m-%dT%H:%i:%s.%fZ') AS observed_at,{quantiles}
         FROM {SUMMARY} WHERE {EXECUTED_DIGEST} LIMIT {}",
        max_digests + 1
    ))
}

pub fn native_digest(value: &str) -> bool {
    matches!(value.len(), 32 | 64) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct DigestRow {
    pub schema: String,
    pub digest: String,
    pub observed_at: UtcInstant,
    pub first_seen: Option<UtcInstant>,
    /// Native entry birth in exact microseconds where the retained counter source provided it.
    pub first_seen_us: Option<Counter>,
    pub last_seen: Option<UtcInstant>,
    pub calls: Counter,
    pub total_ps: Counter,
    pub rows_sent: Option<Counter>,
    pub rows_examined: Option<Counter>,
    pub lock_time_ps: Option<Counter>,
    pub cpu_time_ps: Option<Counter>,
    pub min_ps: Option<Counter>,
    pub max_ps: Option<Counter>,
    pub errors: Option<Counter>,
    pub warnings: Option<Counter>,
    pub rows_affected: Option<Counter>,
    pub temp_tables: Option<Counter>,
    pub disk_temp_tables: Option<Counter>,
    pub sort_merge_passes: Option<Counter>,
    pub full_joins: Option<Counter>,
    pub table_scans: Option<Counter>,
    pub sorted_rows: Option<Counter>,
    pub no_index_used: Option<Counter>,
    pub no_good_index_used: Option<Counter>,
    /// Optional original bytes. An explanation or a normalized digest is not a recorded SQL sample.
    pub sample_sql: Option<String>,
    pub digest_text: Option<String>,
}

impl DigestRow {
    pub fn valid_for(&self, database: &str) -> bool {
        self.schema == database
            && label(&self.schema)
            && native_digest(&self.digest)
            && self.min_ps.zip(self.max_ps).is_none_or(|(min, max)| min <= max)
    }
    pub fn mean_ms(&self) -> Option<f64> {
        (self.calls.get() > 0).then(|| self.total_ps.get() as f64 / self.calls.get() as f64 / 1e9)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct SlowLogRow {
    pub database: String,
    pub observed_at: UtcInstant,
    pub elapsed_ms: f64,
    pub lock_ms: Option<f64>,
    pub rows_sent: Option<Counter>,
    pub rows_examined: Option<Counter>,
    pub statement: Option<String>,
}
impl SlowLogRow {
    pub fn valid_for(&self, database: &str) -> bool {
        self.database == database
            && label(&self.database)
            && self.elapsed_ms.is_finite()
            && self.elapsed_ms >= 0.0
            && self.lock_ms.is_none_or(|ms| ms.is_finite() && ms >= 0.0)
    }
}

/// A summary quantile can be unavailable independently of the histogram or the statement's counter read.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct SummaryRow {
    pub schema: String,
    pub digest: String,
    pub observed_at: UtcInstant,
    pub p95_ps: Option<Counter>,
    pub p99_ps: Option<Counter>,
    pub invalid_native_values: bool,
}
impl SummaryRow {
    pub fn valid_for(&self, database: &str) -> bool {
        self.schema == database && native_digest(&self.digest)
    }

    pub fn distribution(&self) -> Option<RuntimeDistribution> {
        if self.p95_ps.is_none() && self.p99_ps.is_none() && !self.invalid_native_values {
            return None;
        }
        let bound =
            |value| RuntimeQuantile::HistogramUpperBound { lower: None, upper: RuntimeDuration::Picoseconds { value } };
        let observed = RuntimeDistribution {
            source: SUMMARY.into(),
            origin: RuntimeDistributionOrigin::StatementSummary,
            population: DistributionPopulation::NativeCounters { sample_count: None },
            p50: None,
            p95: self.p95_ps.map(bound),
            p99: self.p99_ps.map(bound),
            histogram: Vec::new(),
            issue: self.invalid_native_values.then_some(RuntimeDistributionIssue::InvalidNativeValues),
        };
        Some(valid_distribution(observed))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct HistogramRow {
    pub schema: String,
    pub digest: String,
    pub observed_at: UtcInstant,
    pub low_ps: Counter,
    pub high_ps: Counter,
    pub runs: Counter,
}
impl HistogramRow {
    pub fn valid_for(&self, database: &str) -> bool {
        self.schema == database && native_digest(&self.digest) && self.low_ps < self.high_ps && self.runs.get() != 0
    }
}

pub struct HistogramObservation {
    pub digest: String,
    pub observed_at: UtcInstant,
    pub distribution: RuntimeDistribution,
}

/// Validate every row before retaining a point. No returned rows means no point (and no invented clock).
pub fn histogram_observations(
    rows: &[HistogramRow],
    database: &str,
    requested: &[String],
    max_bins: usize,
) -> Result<Vec<HistogramObservation>> {
    histogram_query(requested, max_bins)?;
    if rows.len() > max_bins {
        return Err(culprit_protocol::CollectionStop::RowLimit.error());
    }
    let requested = requested.iter().map(String::as_str).collect::<BTreeSet<_>>();
    let mut populations: BTreeMap<&str, (&UtcInstant, Vec<RuntimeHistogramBucket>)> = BTreeMap::new();
    for row in rows {
        if row.schema != database || !requested.contains(row.digest.as_str()) {
            return Err(invalid());
        }
        let (clock, buckets) = populations.entry(&row.digest).or_insert_with(|| (&row.observed_at, Vec::new()));
        if *clock != &row.observed_at {
            return Err(invalid());
        }
        if buckets.len() > MAX_RUNTIME_HISTOGRAM_BUCKETS {
            continue;
        }
        buckets.push(RuntimeHistogramBucket {
            lower: RuntimeDuration::Picoseconds { value: row.low_ps },
            upper: RuntimeDuration::Picoseconds { value: row.high_ps },
            samples: row.runs,
        });
    }
    Ok(populations
        .into_iter()
        .map(|(digest, (clock, bins))| HistogramObservation {
            digest: digest.into(),
            observed_at: clock.clone(),
            distribution: valid_distribution(RuntimeDistribution::native_histogram(HISTOGRAM, bins)),
        })
        .collect())
}

fn valid_distribution(distribution: RuntimeDistribution) -> RuntimeDistribution {
    if distribution.is_valid() {
        distribution
    } else {
        RuntimeDistribution::unavailable(
            &distribution.source,
            distribution.origin,
            distribution.issue.unwrap_or(RuntimeDistributionIssue::InvalidNativeValues),
        )
    }
}
