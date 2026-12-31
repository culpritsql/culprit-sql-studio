//! Digest layout is discovered once. No read of the counters asks for the sample that a server keeps of a statement, because it
//! has the values.
use super::*;
use crate::reads::session::Value;
use crate::{
    digest_history::{DigestDefinition, DigestList, DigestOverview, LeastWork},
    workload,
};
use culprit_model::NativeQueryIdentity;
use culprit_model::{
    Counter,
    waits::{WaitClass, WaitStat},
    workload::StatementTemporaryWork,
};
use std::{collections::BTreeSet, time::Duration};
#[cfg(test)]
pub use workload::{outcome_projection, temporary_projection};
#[cfg(test)]
mod outcome_tests;

pub use crate::digest_history::MYSQL_DIGEST_SOURCE as SOURCE;
pub const LOCK_TIME_COLUMN: &str = "SUM_LOCK_TIME";
#[cfg(test)]
pub use crate::digest_history::LOCK_TIME_METRIC;

fn temporary_count(row: &Rec, columns: &BTreeSet<String>, column: &str) -> Result<Option<Counter>> {
    if columns.contains(column) { row.unsigned(column).map(|value| value.map(Counter::new)) } else { Ok(None) }
}

/// These count native table creations and sort passes, never bytes, current allocations or elapsed spill time.
/// MySQL's disk-table count omits TempTable memory-mapped overflow; its zero cannot establish absent temp I/O.
/// https://dev.mysql.com/doc/refman/8.4/en/internal-temporary-tables.html
/// MariaDB retains the same native counters, without implying the same storage engines or overflow mechanisms.
pub fn temporary_work(row: &Rec, columns: &BTreeSet<String>) -> Result<Option<StatementTemporaryWork>> {
    let created_tables = temporary_count(row, columns, workload::CREATED_TABLES)?;
    let disk_tables = temporary_count(row, columns, workload::DISK_TABLES)?;
    let sort_merge_passes = temporary_count(row, columns, workload::SORT_MERGE_PASSES)?;
    Ok((created_tables.is_some() || disk_tables.is_some() || sort_merge_passes.is_some()).then(|| {
        StatementTemporaryWork::TableCreation { source: SOURCE.into(), created_tables, disk_tables, sort_merge_passes }
    }))
}

/// Keep the native subtotal, not a complete lock-wait breakdown or a particular lock resource.
/// MySQL 8.0.28 fixed TABLE/DATA lock accounting (Bug 33236909); that does not establish MariaDB's coverage.
/// https://dev.mysql.com/doc/relnotes/mysql/8.0/en/news-8-0-28.html
pub fn lock_time_ms(row: &Rec) -> Result<Option<f64>> {
    row.unsigned(LOCK_TIME_COLUMN).map(|value| value.map(|ps| ps as f64 / 1_000_000_000.0))
}

pub fn lock_waits(milliseconds: Option<f64>) -> Vec<WaitStat> {
    milliseconds
        .filter(|ms| *ms > 0.0)
        .map(|wait_ms| WaitStat {
            mechanism: None,
            category: Some(WaitClass::Lock),
            wait_type: Some(format!("{SOURCE}.{LOCK_TIME_COLUMN}")),
            wait_ms: Some(wait_ms),
            tasks: None,
        })
        .into_iter()
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    pub columns: BTreeSet<String>,
    pub cpu_enabled: bool,
    pub digest_enabled: bool,
}
impl Layout {
    pub async fn read<R: QueryRead>(reader: &mut R) -> Result<Self> {
        let columns = columns(reader).await?;
        let consumers = reader.read(workload::STATEMENT_CONSUMERS_SQL, vec![], 5).await?;
        let consumers = workload::decode_statement_consumers(&consumers)?;
        Ok(Self { columns, cpu_enabled: consumers.cpu_enabled, digest_enabled: consumers.digest_enabled })
    }
    /// The layout of a server with every column that a read can use. A server without an optional one sends less.
    pub(crate) fn known() -> Self {
        Self { columns: workload::known_digest_columns(), cpu_enabled: true, digest_enabled: true }
    }
    pub fn has(&self, name: &str) -> bool {
        self.columns.contains(name)
    }
    pub fn require(&self) -> Result<()> {
        if !self.digest_enabled {
            return Err(workload::statements_not_counted().into_error());
        }
        if ["SCHEMA_NAME", "DIGEST", "DIGEST_TEXT", "COUNT_STAR", "SUM_TIMER_WAIT"].iter().all(|name| self.has(name)) {
            Ok(())
        } else {
            Err(invalid())
        }
    }
    pub fn counters_query(&self, list: &DigestList, limit: u32) -> Result<String> {
        self.require()?;
        workload::statement_counters_query(&self.columns, self.cpu_enabled, list, limit)
    }
    pub fn definitions_query(&self, list: &DigestList, limit: u32, sql_limit: usize) -> Result<String> {
        self.require()?;
        Ok(workload::statement_definitions_query(&self.columns, list, limit, sql_limit))
    }
    pub fn texts_query(&self, digests: usize, sql_limit: usize) -> String {
        workload::statement_texts_query(&self.columns, digests, sql_limit)
    }
    /// One pass through the digests of all schemas.
    pub async fn overview<R: QueryRead>(&self, reader: &mut R, database: &str) -> Result<DigestOverview> {
        let row = one(reader, &DigestOverview::sql(&self.columns), parameters(database)).await?;
        DigestOverview::decode(&row, &self.columns)
    }
    /// One more pass, for a schema with more digests than a read lists.
    pub async fn least_work<R: QueryRead>(
        &self,
        reader: &mut R,
        database: &str,
        listed: u32,
    ) -> Result<(LeastWork, Duration)> {
        LeastWork::decode(&one(reader, &LeastWork::sql(&self.columns, listed), parameters(database)).await?)
    }
}

pub async fn columns<R: QueryRead>(reader: &mut R) -> Result<BTreeSet<String>> {
    reader
        .read(crate::workload::DIGEST_COLUMNS_QUERY, vec![], 128)
        .await?
        .iter()
        .map(|row| text(row, "name").map(|name| name.to_ascii_uppercase()))
        .collect()
}

fn identity(row: &Rec, database: &str) -> Result<NativeQueryIdentity> {
    crate::scan::statement_outcomes::digest_identity(row, database, row.has_column("first_seen_us"))
}
pub fn counters(row: &Rec, layout: &Layout, database: &str) -> Result<culprit_protocol::StatementCounterSample> {
    use crate::workload::DigestRow;
    use culprit_model::{Counter, UtcInstant};

    let identity = identity(row, database)?;
    let required = |field| integer(row, field).map(Counter::new);
    let known = |field| match layout.has(field) {
        true => required(field).map(Some),
        false => Ok(None),
    };
    let optional = |field| match layout.has(field) {
        true => row.unsigned(field).map(|value| value.map(Counter::new)),
        false => Ok(None),
    };
    let measured = DigestRow {
        schema: database.into(),
        digest: identity.query_id.clone(),
        observed_at: UtcInstant::parse(&text(row, "observed_at")?)?,
        first_seen: None,
        first_seen_us: identity.qualifiers.get("first_seen_us").map(|value| Counter::parse(value)).transpose()?,
        last_seen: None,
        calls: required("COUNT_STAR")?,
        total_ps: required("SUM_TIMER_WAIT")?,
        rows_sent: known("SUM_ROWS_SENT")?,
        rows_examined: known("SUM_ROWS_EXAMINED")?,
        lock_time_ps: known(LOCK_TIME_COLUMN)?,
        cpu_time_ps: if layout.cpu_enabled { known("SUM_CPU_TIME")? } else { None },
        min_ps: None,
        max_ps: None,
        errors: optional("SUM_ERRORS")?,
        warnings: optional("SUM_WARNINGS")?,
        rows_affected: known("SUM_ROWS_AFFECTED")?,
        temp_tables: optional(workload::CREATED_TABLES)?,
        disk_temp_tables: optional(workload::DISK_TABLES)?,
        sort_merge_passes: optional(workload::SORT_MERGE_PASSES)?,
        full_joins: known("SUM_SELECT_FULL_JOIN")?,
        table_scans: known("SUM_SELECT_SCAN")?,
        sorted_rows: known("SUM_SORT_ROWS")?,
        no_index_used: known("SUM_NO_INDEX_USED")?,
        no_good_index_used: known("SUM_NO_GOOD_INDEX_USED")?,
        sample_sql: None,
        digest_text: None,
    };
    if !measured.valid_for(database) {
        return Err(invalid());
    }
    measured.into_counters(identity)
}

/// The ordinary digest read supplies a partial roster and its own native clock.
pub fn read_outcomes(
    rows: &[&Rec],
    columns: &BTreeSet<String>,
    database: culprit_model::DatabaseIdentity,
) -> Result<crate::scan::statement_outcomes::StatementOutcomeRead> {
    use crate::scan::statement_outcomes::{DigestPoint, StatementOutcomeRead};
    let points = rows
        .iter()
        .map(|row| DigestPoint::decode(*row, &database.database, columns, row.has_column("first_seen_us")))
        .collect::<Result<_>>()?;
    StatementOutcomeRead::new(database, points)
}
pub fn definition(
    row: &Rec,
    database: &str,
    sql_limit: usize,
    grammar: &culprit_model::GrammarProfile,
) -> Result<DigestDefinition> {
    DigestDefinition::from_row(
        identity(row, database)?,
        row.unsigned("source_text_bytes")?,
        row.native_text("sql_text")?,
        sql_limit,
        grammar,
    )
}

pub fn parameters(database: &str) -> Vec<Value> {
    vec![Value::from(database)]
}
