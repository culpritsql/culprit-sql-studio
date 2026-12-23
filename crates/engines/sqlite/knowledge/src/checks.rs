//! SQLite checks over file facts and separately qualified application-log observations.

const APPLICABLE_ENGINES: &[culprit_model::EngineId] = &[crate::ID];

mod config;
pub use config::ConfigDiagnosis;
#[cfg(test)]
pub(crate) use config::words as config_words;

pub mod diagnoses;

use culprit_check_kit::Words;
use culprit_model::{
    CheckId, Fix, Severity, UtcInstant,
    catalog::{IndexStat, TableStat},
    finding::{Actionability, Subject, SubjectKind},
    format,
    measurement::CounterReading,
    t,
    workload::LoggedFailure,
};

const FREE_BYTES_AT_LEAST: f64 = 16.0 * 1024.0 * 1024.0;
const FREE_SHARE_AT_LEAST: f64 = 0.25;
const LARGE_TABLE_ROWS: f64 = 10_000.0;
const WAL_BYTES_AT_LEAST: f64 = 64.0 * 1024.0 * 1024.0;
const WAL_GROWTH_AT_LEAST: f64 = 16.0 * 1024.0 * 1024.0;

pub fn supports_wal_finding(check: &CheckId) -> bool {
    check == &diagnoses::WAL.id
}

fn subject(kind: SubjectKind, name: impl Into<String>) -> Subject {
    Subject { kind, name: name.into() }
}

pub struct LargeWal<'s> {
    pub bytes: f64,
    before: Option<(&'s str, f64)>,
}

pub fn assess_wal<'s>(bytes: Option<f64>, earlier: Option<(&'s str, f64)>) -> Option<LargeWal<'s>> {
    let bytes = bytes.filter(|size| size.is_finite() && *size >= 0.0)?;
    let before = earlier.map(|(at, count)| (at, bytes - count));
    if bytes < WAL_BYTES_AT_LEAST && before.is_none_or(|(_, growth)| growth < WAL_GROWTH_AT_LEAST) {
        return None;
    }
    Some(LargeWal { bytes, before })
}
pub fn decide_wal<'s>(
    bytes: Option<f64>,
    current: &UtcInstant,
    comparable_before: Option<&'s CounterReading>,
) -> Option<LargeWal<'s>> {
    let now = format::epoch_seconds(current.as_str())?;
    let earlier = comparable_before
        .filter(|point| format::epoch_seconds(&point.at).is_some_and(|at| at < now))
        .map(|point| (point.at.as_str(), point.count));
    assess_wal(bytes, earlier)
}

pub struct LoggedError<'s> {
    pub failure: &'s LoggedFailure,
    code: ErrorCode,
    critical: bool,
}

impl LoggedError<'_> {
    pub fn is_allocation_failure(&self) -> bool {
        self.code == ErrorCode::Allocation
    }

    pub fn verdict(&self) -> (Severity, Actionability) {
        if self.critical {
            (Severity::Medium, Actionability::NeedsAttention)
        } else {
            (Severity::Low, Actionability::Information)
        }
    }
}

pub fn assess_log_failure(failure: &LoggedFailure, now: Option<f64>, window_seconds: f64) -> Option<LoggedError<'_>> {
    if !failure.count.is_finite() || failure.count <= 0.0 {
        return None;
    }
    let last = failure.last_at.as_ref().map(UtcInstant::epoch_seconds);
    let recent = now.zip(last).is_some_and(|(now, at)| at <= now && at >= now - window_seconds);
    let code = ErrorCode::of(&failure.code);
    let critical = recent && matches!(code, ErrorCode::Full | ErrorCode::Storage | ErrorCode::Allocation);
    Some(LoggedError { failure, code, critical })
}

/// What the file establishes, one finding each.
pub enum ConfigCase<'s> {
    /// No planner statistics while there are this many secondary indexes to choose between; `rows_known`: every
    /// table's size is.
    NoStatistics { secondary: usize, rows_known: bool },
    /// Pages deleted rows left behind: their bytes, their share of the file, and whether it vacuums incrementally.
    FreePages { free_bytes: f64, share: f64, incremental: bool },
    /// This many foreign keys declared while PRAGMA foreign_keys is off.
    ForeignKeysOff { count: usize },
    /// A table whose indexes lack statistics while sqlite_stat1 exists.
    IndexStatistics { table: &'s TableStat, missing: Vec<&'s IndexStat> },
}

pub struct ConfigInput<'a> {
    pub has_statistics: bool,
    pub tables: &'a [TableStat],
    pub indexes: &'a [IndexStat],
    pub pages: Option<f64>,
    pub free_pages: Option<f64>,
    pub page_size: Option<f64>,
    pub auto_vacuum: Option<u8>,
    pub foreign_keys: usize,
    /// This belongs to the current connection; it is not a file setting.
    pub foreign_keys_enabled: Option<bool>,
}

pub fn decide_config<'a>(input: &ConfigInput<'a>) -> Vec<ConfigCase<'a>> {
    let mut cases = Vec::new();
    if !input.has_statistics {
        let secondary = input.indexes.iter().filter(|index| !index.is_primary_key).count();
        let tables = input.tables.iter().filter(|table| !table.is_virtual()).collect::<Vec<_>>();
        let rows_known = !tables.is_empty() && tables.iter().all(|table| table.rows.is_some());
        let largest = tables.iter().filter_map(|table| table.rows).fold(0.0, f64::max);
        if secondary > 0 && (!rows_known || largest >= LARGE_TABLE_ROWS) {
            cases.push(ConfigCase::NoStatistics { secondary, rows_known });
        }
    }
    if let Some((free, pages, size)) = input
        .free_pages
        .zip(input.pages)
        .zip(input.page_size)
        .map(|((f, p), s)| (f, p, s))
        .filter(|(free, pages, size)| [*free, *pages, *size].into_iter().all(|n| n.is_finite() && n >= 0.0))
    {
        let free_bytes = free * size;
        let share = free / pages.max(1.0);
        if free_bytes >= FREE_BYTES_AT_LEAST && share >= FREE_SHARE_AT_LEAST {
            cases.push(ConfigCase::FreePages { free_bytes, share, incremental: input.auto_vacuum == Some(2) });
        }
    }
    if input.foreign_keys > 0 && input.foreign_keys_enabled == Some(false) {
        cases.push(ConfigCase::ForeignKeysOff { count: input.foreign_keys });
    }
    if input.has_statistics {
        for table in input.tables.iter().filter(|table| !table.is_virtual()) {
            let unique_table = input
                .tables
                .iter()
                .filter(|other| {
                    other.schema.eq_ignore_ascii_case(&table.schema) && other.name.eq_ignore_ascii_case(&table.name)
                })
                .count()
                == 1;
            if !unique_table {
                continue;
            }
            let missing = input
                .indexes
                .iter()
                .filter(|index| {
                    index.schema.eq_ignore_ascii_case(&table.schema)
                        && index.table.eq_ignore_ascii_case(&table.name)
                        && !index.is_primary_key
                        && index.has_statistics == Some(false)
                })
                .collect::<Vec<_>>();
            if !missing.is_empty() && table.rows.is_none_or(|rows| rows >= LARGE_TABLE_ROWS) {
                cases.push(ConfigCase::IndexStatistics { table, missing });
            }
        }
    }
    cases
}

pub fn wal_words(wal: &LargeWal<'_>) -> Words {
    Words {
        title: t!("check.sqlite_wal.title", size = format::bytes(wal.bytes)),
        summary: [
            t!("check.sqlite_wal.summary.read"),
            match wal.before.map(|(at, growth)| (format::moment(at), growth)) {
                Some((at, growth)) if growth < 0.0 => {
                    t!("check.sqlite_wal.summary.shrank", size = format::bytes(growth.abs()), at = at)
                }
                Some((at, growth)) => {
                    t!("check.sqlite_wal.summary.grew", size = format::bytes(growth.abs()), at = at)
                }
                None => t!("check.sqlite_wal.summary.no_earlier"),
            },
            t!("check.sqlite_wal.summary.not_established"),
        ]
        .join(" "),
        impact_label: t!("check.sqlite_wal.impact"),
        metric_labels: vec![t!("check.sqlite_wal.metric.length")],
        fix: Some(Fix { summary: t!("check.sqlite_wal.fix"), sql: None, cost: None }),
        verify: vec![t!("check.sqlite_wal.verify")],
        ..Words::default()
    }
}

/// The codes Culprit knows the meaning of.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ErrorCode {
    Busy,
    Locked,
    BusySnapshot,
    Constraint,
    Full,
    ReadOnly,
    /// SQLITE_IOERR and SQLITE_CORRUPT.
    Storage,
    /// A required allocation failed, without identifying the consumer responsible for the pressure.
    Allocation,
    Unrecognized,
}

/// Whether `code` is one of SQLite's own that a finding explains.
pub fn is_error_code(code: &str) -> bool {
    !matches!(ErrorCode::of(code), ErrorCode::Unrecognized)
}

impl ErrorCode {
    fn of(code: &str) -> Self {
        match code {
            "SQLITE_BUSY" => ErrorCode::Busy,
            "SQLITE_LOCKED" => ErrorCode::Locked,
            "SQLITE_BUSY_SNAPSHOT" => ErrorCode::BusySnapshot,
            "SQLITE_CONSTRAINT" => ErrorCode::Constraint,
            "SQLITE_FULL" => ErrorCode::Full,
            "SQLITE_READONLY" => ErrorCode::ReadOnly,
            "SQLITE_IOERR" | "SQLITE_CORRUPT" => ErrorCode::Storage,
            "SQLITE_NOMEM" | "SQLITE_IOERR_NOMEM" => ErrorCode::Allocation,
            _ => ErrorCode::Unrecognized,
        }
    }

    /// What the code says happened.
    fn why(self) -> String {
        match self {
            ErrorCode::Busy => t!("check.logged_errors.why.busy"),
            ErrorCode::Locked => t!("check.logged_errors.why.locked"),
            ErrorCode::BusySnapshot => t!("check.logged_errors.why.busy_snapshot"),
            ErrorCode::Constraint => t!("check.logged_errors.why.constraint"),
            ErrorCode::Full => t!("check.logged_errors.why.full"),
            ErrorCode::ReadOnly => t!("check.logged_errors.why.readonly"),
            ErrorCode::Storage => t!("check.logged_errors.why.storage"),
            ErrorCode::Allocation => t!("check.logged_errors.why.allocation"),
            ErrorCode::Unrecognized => t!("check.logged_errors.why.unrecognized"),
        }
    }

    /// What to do about it.
    fn fix(self) -> String {
        match self {
            ErrorCode::Busy => t!("check.logged_errors.fix.busy"),
            ErrorCode::Locked => t!("check.logged_errors.fix.locked"),
            ErrorCode::BusySnapshot => t!("check.logged_errors.fix.busy_snapshot"),
            ErrorCode::Constraint => t!("check.logged_errors.fix.constraint"),
            ErrorCode::Full => t!("check.logged_errors.fix.full"),
            ErrorCode::ReadOnly => t!("check.logged_errors.fix.readonly"),
            ErrorCode::Storage => t!("check.logged_errors.fix.storage"),
            ErrorCode::Allocation => t!("check.logged_errors.fix.allocation"),
            ErrorCode::Unrecognized => t!("check.logged_errors.fix.unrecognized"),
        }
    }
}

pub fn logged_error_words(error: &LoggedError<'_>) -> Words {
    let e = error.failure;
    let count = format::count(e.count);
    let dated = match &e.last_at {
        Some(at) => t!("check.logged_errors.summary.latest", at = format::moment(at.as_str())),
        None => t!("check.logged_errors.summary.undated"),
    };
    Words {
        title: t!("check.logged_errors.title", code = &e.code, count = count.clone()),
        summary: [
            error.code.why(),
            t!("check.logged_errors.summary.records"),
            dated,
            t!("check.logged_errors.summary.durations"),
        ]
        .join(" "),
        impact_label: t!("check.logged_errors.impact", count = count),
        metric_labels: vec![
            t!("check.logged_errors.metric.code"),
            t!("check.logged_errors.metric.statement"),
            t!("check.logged_errors.metric.records"),
        ],
        fix: Some(Fix { summary: error.code.fix(), sql: None, cost: None }),
        verify: vec![t!("check.logged_errors.verify")],
        ..Words::default()
    }
}

pub const CLEANUP_CHECK_WORDS: culprit_check_kit::maintenance::CleanupWords =
    culprit_check_kit::maintenance::CleanupWords {
        title: |_, open| culprit_model::t!("check.held_cleanup.title.sqlite", open = open),
        summary: || culprit_model::t!("check.held_cleanup.summary.sqlite"),
    };

pub fn run_variation_words() -> String {
    culprit_model::t!("check.unstable_query.summary.sqlite")
}
