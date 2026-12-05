//! SQLite checks over file facts and separately qualified application-log observations.

use culprit_check_kit::{Finding, Words};
use culprit_model::{
    CheckId, EngineOwners, FindingId, Fix, Metric, Result, Severity, Unit, UtcInstant,
    catalog::{IndexStat, TableStat},
    catalog_key,
    finding::{Actionability, Category, Confidence, Impact, QueryRef, Subject, SubjectKind},
    format, t,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

const FREE_BYTES_AT_LEAST: f64 = 16.0 * 1024.0 * 1024.0;
const FREE_SHARE_AT_LEAST: f64 = 0.25;
const LARGE_TABLE_ROWS: f64 = 10_000.0;
const WAL_BYTES_AT_LEAST: f64 = 64.0 * 1024.0 * 1024.0;
const WAL_GROWTH_AT_LEAST: f64 = 16.0 * 1024.0 * 1024.0;

pub const CHECKS: &[&str] = &["config", "logged-errors", "sqlite-wal"];

fn subject(kind: SubjectKind, name: impl Into<String>) -> Subject {
    Subject { kind, name: name.into() }
}

fn base_score(severity: Severity) -> f64 {
    match severity {
        Severity::Low => 8.0,
        Severity::Medium => 22.0,
        Severity::High => 45.0,
    }
}

fn finding(check: &str, key: &str, category: Category, subject: Subject) -> Result<Finding> {
    let check = CheckId::parse(check)?;
    Ok(Finding {
        id: FindingId::new(&check, key)?,
        check,
        category,
        subject,
        severity: Severity::Low,
        confidence: Confidence::Medium,
        actionability: Actionability::default(),
        impact: Impact::default(),
        title: String::new(),
        summary: String::new(),
        fix: None,
        metrics: Vec::new(),
        queries: Vec::new(),
        verify: Vec::new(),
        verification_basis: Default::default(),
        caveats: Vec::new(),
        last_seen: None,
        inactive: false,
        facts: Default::default(),
    })
}

pub fn config_verdict(_: &ConfigCase<'_>) -> Severity {
    Severity::Low
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct WalPoint {
    pub at: UtcInstant,
    pub count: f64,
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
    comparable_before: Option<&'s WalPoint>,
) -> Option<LargeWal<'s>> {
    let now = culprit_model::parse_utc_instant(current.as_str()).ok()?;
    let earlier = comparable_before
        .filter(|point| {
            point.count.is_finite()
                && point.count >= 0.0
                && culprit_model::parse_utc_instant(point.at.as_str()).is_ok_and(|at| at < now)
        })
        .map(|point| (point.at.as_str(), point.count));
    assess_wal(bytes, earlier)
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct LogFailure {
    pub query_id: String,
    pub code: String,
    pub statement: String,
    pub count: f64,
    pub last_at: Option<UtcInstant>,
}

#[derive(Clone, Copy)]
pub struct LogFailureReading<'s> {
    pub query_id: &'s str,
    pub code: &'s str,
    pub statement: &'s str,
    pub count: f64,
    pub last_at: Option<&'s str>,
}

pub struct LoggedError<'s> {
    pub failure: LogFailureReading<'s>,
    code: ErrorCode,
    critical: bool,
    workload_reference: bool,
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

pub fn decide_logged_error<'s>(
    failure: &'s LogFailure,
    current: &UtcInstant,
    window_minutes: u32,
    workload_reference: bool,
) -> Option<LoggedError<'s>> {
    assess_log_failure(
        LogFailureReading {
            query_id: &failure.query_id,
            code: &failure.code,
            statement: &failure.statement,
            count: failure.count,
            last_at: failure.last_at.as_ref().map(UtcInstant::as_str),
        },
        format::epoch_seconds(current.as_str()),
        f64::from(window_minutes) * 60.0,
        workload_reference,
    )
}

pub fn assess_log_failure(
    failure: LogFailureReading<'_>,
    now: Option<f64>,
    window_seconds: f64,
    workload_reference: bool,
) -> Option<LoggedError<'_>> {
    if !failure.count.is_finite() || failure.count <= 0.0 {
        return None;
    }
    let last = failure.last_at.and_then(format::epoch_seconds);
    let recent = now.zip(last).is_some_and(|(now, at)| at <= now && at >= now - window_seconds);
    let code = ErrorCode::of(failure.code);
    let critical = recent && matches!(code, ErrorCode::Full | ErrorCode::Storage | ErrorCode::Allocation);
    Some(LoggedError { failure, code, critical, workload_reference })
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

fn statistics_finding(database: &str, secondary: usize, rows_known: bool) -> Result<Finding> {
    let mut f =
        finding("config", "sqlite-statistics", Category::Maintenance, subject(SubjectKind::Database, database))?;
    f.title = t!("check.config.sqlite_statistics.title");
    let mut summary = vec![t!("check.config.sqlite_statistics.summary", n = secondary, count = secondary.to_string())];
    if !rows_known {
        summary.push(t!("check.config.sqlite_statistics.sizes_unknown"));
    }
    f.summary = summary.join(" ");
    f.severity = Severity::Low;
    f.impact.score = base_score(Severity::Low);
    f.impact.set_label(t!("check.config.sqlite_statistics.impact"));
    f.confidence = Confidence::High;
    f.metrics.push(Metric::said(
        catalog_key!("check.config.sqlite_statistics.metric.secondary"),
        secondary as f64,
        Unit::Count,
    ));
    f.facts.advice.upkeep_on_connection_close = true;
    f.fix = Some(Fix {
        summary: t!("check.config.sqlite_statistics.fix"),
        sql: Some("ANALYZE;".into()),
        cost: Some(t!("check.config.sqlite_statistics.fix_cost")),
    });
    f.verify = vec![t!("check.config.sqlite_statistics.verify")];
    Ok(f)
}

fn free_space_finding(database: &str, free_bytes: f64, share: f64, incremental: bool) -> Result<Finding> {
    let mut f =
        finding("config", "sqlite-free-pages", Category::Maintenance, subject(SubjectKind::Database, database))?;
    let size = format::bytes(free_bytes);
    f.title = t!("check.config.sqlite_free_pages.title", size = &size, share = format::percent(share));
    f.summary = t!("check.config.sqlite_free_pages.summary");
    f.severity = Severity::Low;
    f.impact.score = base_score(Severity::Low);
    f.impact.set_label(t!("check.config.sqlite_free_pages.impact", size = &size));
    f.confidence = Confidence::High;
    f.metrics.push(Metric::said(
        catalog_key!("check.config.sqlite_free_pages.metric.free_pages"),
        free_bytes,
        Unit::Bytes,
    ));
    f.metrics.push(Metric::said(catalog_key!("check.config.sqlite_free_pages.metric.share"), share, Unit::Ratio));
    f.fix = Some(if incremental {
        Fix {
            summary: t!("check.config.sqlite_free_pages.fix.incremental"),
            sql: Some("PRAGMA incremental_vacuum;".into()),
            cost: None,
        }
    } else {
        Fix {
            summary: t!("check.config.sqlite_free_pages.fix.vacuum"),
            sql: Some("PRAGMA auto_vacuum = INCREMENTAL;\nVACUUM;".into()),
            cost: Some(t!("check.config.sqlite_free_pages.fix_cost.vacuum")),
        }
    });
    f.verify = vec![t!("check.config.sqlite_free_pages.verify")];
    Ok(f)
}

fn foreign_keys_off_finding(database: &str, count: usize) -> Result<Finding> {
    let mut f =
        finding("config", "sqlite-foreign-keys", Category::Maintenance, subject(SubjectKind::Database, database))?;
    let said = count.to_string();
    f.title = t!("check.config.sqlite_foreign_keys.title");
    f.summary = t!("check.config.sqlite_foreign_keys.summary", n = count, count = &said);
    f.severity = Severity::Low;
    f.impact.score = base_score(Severity::Low);
    f.impact.set_label(t!("check.config.sqlite_foreign_keys.impact", n = count, count = &said));
    f.confidence = Confidence::High;
    f.metrics.push(Metric::said(
        catalog_key!("check.config.sqlite_foreign_keys.metric.foreign_keys"),
        count as f64,
        Unit::Count,
    ));
    f.fix = Some(Fix {
        summary: t!("check.config.sqlite_foreign_keys.fix"),
        sql: Some("PRAGMA foreign_key_check;\nPRAGMA foreign_keys = ON;".into()),
        cost: None,
    });
    f.verify = vec![t!("check.config.sqlite_foreign_keys.verify")];
    Ok(f)
}

pub fn word_config(database: &str, case: ConfigCase<'_>) -> Result<Finding> {
    Ok(match case {
        ConfigCase::NoStatistics { secondary, rows_known } => statistics_finding(database, secondary, rows_known)?,
        ConfigCase::FreePages { free_bytes, share, incremental } => {
            free_space_finding(database, free_bytes, share, incremental)?
        }
        ConfigCase::ForeignKeysOff { count } => foreign_keys_off_finding(database, count)?,
        ConfigCase::IndexStatistics { table: t, missing } => {
            let mut f = finding(
                "config",
                &format!("sqlite-statistics:{}", t.qualified()),
                Category::Maintenance,
                subject(SubjectKind::Table, t.qualified()),
            )?;
            let count = missing.len().to_string();
            f.title =
                t!("check.config.sqlite_index_statistics.title", table = &t.name, n = missing.len(), count = &count);
            f.summary = t!("check.config.sqlite_index_statistics.summary");
            f.severity = Severity::Low;
            f.confidence = Confidence::High;
            f.impact.score = base_score(Severity::Low);
            f.impact.set_label(t!("check.config.sqlite_index_statistics.impact", n = missing.len(), count = &count));
            f.metrics.push(Metric::said_text(
                catalog_key!("check.config.sqlite_index_statistics.metric.indexes"),
                missing.iter().map(|i| i.name.as_str()).collect::<Vec<_>>().join(", "),
            ));
            f.fix = Some(Fix {
                summary: t!("check.config.sqlite_index_statistics.fix"),
                sql: Some(format!(
                    "ANALYZE {};",
                    culprit_sqlite_portable::PROFILE.dialect().qualified(&[&t.schema, &t.name])
                )),
                cost: Some(t!("check.config.sqlite_index_statistics.fix_cost")),
            });
            f.verify = vec![t!("check.config.sqlite_index_statistics.verify")];
            f
        }
    })
}
pub fn word_wal(database: &str, wal: LargeWal<'_>) -> Result<Finding> {
    let mut f = finding("sqlite-wal", database, Category::Maintenance, subject(SubjectKind::Database, database))?;
    let words = wal_words(&wal);
    f.title = words.title;
    f.summary = words.summary;
    f.severity = Severity::Low;
    f.actionability = Actionability::Information;
    f.confidence = Confidence::High;
    f.impact.score = base_score(f.severity);
    f.impact.set_label(words.impact_label);
    f.metrics = vec![Metric::said(catalog_key!("check.sqlite_wal.metric.length"), wal.bytes, Unit::Bytes)];
    f.fix = words.fix;
    f.verify = words.verify;
    Ok(f)
}

pub fn wal_words(wal: &LargeWal<'_>) -> Words {
    Words {
        title: t!("check.sqlite_wal.title", size = format::bytes(wal.bytes)),
        summary: [
            t!("check.sqlite_wal.summary.read"),
            match wal.before {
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

pub fn word_logged_error(error: LoggedError<'_>) -> Result<Finding> {
    let (severity, actionability) = error.verdict();
    let words = logged_error_words(&error);
    let LoggedError { failure: e, workload_reference, .. } = error;
    let mut f = finding(
        "logged-errors",
        &format!("{}:{}", e.query_id, e.code),
        Category::Queries,
        subject(SubjectKind::Query, e.query_id),
    )?;
    f.facts.workload_dependency = Some(culprit_model::finding::WorkloadDependency::Independent);
    f.title = words.title;
    f.summary = words.summary;
    (f.severity, f.actionability) = (severity, actionability);
    f.confidence = Confidence::High;
    f.impact.score = base_score(f.severity);
    f.impact.set_label(words.impact_label);
    f.metrics = vec![
        Metric::said_text(catalog_key!("check.logged_errors.metric.code"), e.code),
        Metric::said_text(catalog_key!("check.logged_errors.metric.statement"), e.statement),
        Metric::said(catalog_key!("check.logged_errors.metric.records"), e.count, Unit::Count),
    ];
    if workload_reference {
        f.queries.push(QueryRef { id: e.query_id.to_owned(), plan_node: None, note: None });
    }
    f.fix = words.fix;
    f.verify = words.verify;
    Ok(f)
}

pub fn logged_error_words(error: &LoggedError<'_>) -> Words {
    let e = error.failure;
    let count = format::count(e.count);
    let dated = match e.last_at {
        Some(at) => t!("check.logged_errors.summary.latest", at = at),
        None => t!("check.logged_errors.summary.undated"),
    };
    Words {
        title: t!("check.logged_errors.title", code = e.code, count = count.clone()),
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
