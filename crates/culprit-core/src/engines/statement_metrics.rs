use std::borrow::Cow;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::i18n::{self, CatalogKey};
use crate::{catalog_key, key};

/// What the engine calls finding a statement's plan before running it: SQL Server compiles, the others plan. Messages
/// `select` on it (`{planning, select, compiling {..} other {..}}`), so another language's words can agree with it.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum PlanningStep {
    Planning,
    Compiling,
}

impl PlanningStep {
    /// The message key of its label: "Planning", "Compiling".
    pub fn label_key(self) -> &'static str {
        match self {
            PlanningStep::Planning => key!("core.engines.planning.planning"),
            PlanningStep::Compiling => key!("core.engines.planning.compiling"),
        }
    }
}

/// The log a statement's changes are written to before they reach the data files: PostgreSQL's WAL, the others'
/// transaction log. Messages `select` on it (`{log, select, wal {..} other {..}}`).
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum WriteLog {
    Unavailable,
    Wal,
    TransactionLog,
}

impl WriteLog {
    /// The message key of its name in a sentence: "WAL", "log".
    pub fn name_key(self) -> &'static str {
        match self {
            WriteLog::Unavailable => key!("core.engines.clickhouse.no_log"),
            WriteLog::Wal => key!("core.engines.log.wal"),
            WriteLog::TransactionLog => key!("core.engines.log.transaction_log"),
        }
    }

    /// The message key of the label of what a statement wrote to it: "WAL written", "Log written".
    pub fn written_key(self) -> &'static str {
        match self {
            WriteLog::Unavailable => key!("core.engines.clickhouse.no_log"),
            WriteLog::Wal => key!("core.engines.log_written.wal"),
            WriteLog::TransactionLog => key!("core.engines.log_written.transaction_log"),
        }
    }
}

/// What a statement's reads are counted in: pages on most engines, rows examined on MySQL and MariaDB (the rows the
/// storage engine handed to the server). Messages `select` on it.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum ReadUnit {
    RowsRead,
    Pages,
    RowsExamined,
}

impl ReadUnit {
    /// The message key of a run's reads as a metric's label: "Pages read per run", "Rows examined per run".
    pub fn per_run_key(self) -> &'static str {
        match self {
            ReadUnit::RowsRead => key!("core.engines.clickhouse.reads"),
            ReadUnit::Pages => key!("common.metric.pages_read_per_run"),
            ReadUnit::RowsExamined => key!("common.metric.rows_examined_per_run"),
        }
    }
}

/// What the row count of a statement that writes means: the rows it touched, the rows it changed, or (where the engine
/// counts nothing else) the rows it returned.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum WriteRows {
    Rows,
    Changed,
    Returned,
}

impl WriteRows {
    /// The message key of a run's rows as a metric's label: "Rows changed per run".
    pub fn per_run_key(self) -> CatalogKey<'static> {
        match self {
            WriteRows::Rows => catalog_key!("core.engines.write_rows.rows"),
            WriteRows::Changed => catalog_key!("core.engines.write_rows.changed"),
            WriteRows::Returned => catalog_key!("common.metric.rows_returned_per_run"),
        }
    }

    /// The message key of the rows of all its runs as a metric's label: "Rows changed".
    pub fn total_key(self) -> &'static str {
        match self {
            WriteRows::Rows => key!("common.metric.rows"),
            WriteRows::Changed => key!("core.engines.write_rows.changed_total"),
            WriteRows::Returned => key!("common.metric.rows_returned"),
        }
    }
}

/// Counter semantics shared with the app. Optional facts describe support; a particular scan may still lack data. Its
/// words are message keys, said with [`i18n::t`]; a note's `{engine}` is the server's display name, including product
/// variants such as MariaDB.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
pub struct StatementMetrics {
    pub planning: PlanningStep,
    /// Message key: what [`StatementMetrics::planning`] is called ("Compiling").
    pub planning_label: Cow<'static, str>,
    pub planning_setting: Option<Cow<'static, str>>,
    pub compilation_history: bool,
    pub reads: ReadUnit,
    /// Message key: a run's reads ("Pages read per run").
    pub reads_label: Cow<'static, str>,
    /// What a write's row count means; `None` where the engine counts no rows for a write (MySQL).
    pub write_rows: Option<WriteRows>,
    /// A run's rows of a write, said in the current language when the facts were asked for ("Rows changed per run"),
    /// for the checks that put it on a metric. The app has no use for it.
    #[serde(skip)]
    #[ts(skip)]
    pub write_rows_label: Option<Cow<'static, str>>,
    pub lock_time: bool,
    pub log: WriteLog,
    /// Message key: [`StatementMetrics::log`] in a sentence ("WAL").
    pub log_name: Cow<'static, str>,
    /// Message key: the label of what a statement wrote to it ("WAL written").
    pub log_label: Cow<'static, str>,
    pub missing_costs_note: Option<Cow<'static, str>>,
    pub errors_note: Option<Cow<'static, str>>,
    pub runtime_note: Cow<'static, str>,
    pub runtime_histogram_note: Option<Cow<'static, str>>,
    pub runtime_cache_note: Option<Cow<'static, str>>,
}

impl StatementMetrics {
    /// The words for an engine's planning step, reads, write rows and log, with the run-time note of an engine whose
    /// statistics are aggregates; its file says what else it keeps.
    pub(super) fn new(planning: PlanningStep, reads: ReadUnit, write_rows: Option<WriteRows>, log: WriteLog) -> Self {
        Self {
            planning,
            planning_label: planning.label_key().into(),
            planning_setting: None,
            compilation_history: false,
            reads,
            reads_label: reads.per_run_key().into(),
            write_rows,
            write_rows_label: write_rows.map(|rows| i18n::t(rows.per_run_key(), &[]).into()),
            lock_time: false,
            log,
            log_name: log.name_key().into(),
            log_label: log.written_key().into(),
            missing_costs_note: None,
            errors_note: None,
            runtime_note: key!("core.engines.runtime_note").into(),
            runtime_histogram_note: None,
            runtime_cache_note: None,
        }
    }

    /// YSQL and PostgreSQL share these statement statistics, without sharing heap or WAL measurements.
    pub(super) fn pg_stat_statements(log: WriteLog) -> Self {
        Self {
            planning_setting: Some("pg_stat_statements.track_planning".into()),
            missing_costs_note: Some(key!("core.engines.pg_stat_statements.missing_costs_note").into()),
            runtime_note: key!("core.engines.pg_stat_statements.runtime_note").into(),
            ..Self::new(PlanningStep::Planning, ReadUnit::Pages, Some(WriteRows::Changed), log)
        }
    }
}
