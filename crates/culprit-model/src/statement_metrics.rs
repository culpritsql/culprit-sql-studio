use std::borrow::Cow;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[cfg(doc)]
use crate::i18n;
use crate::i18n::CatalogKey;
use crate::{catalog_key, key};

/// What the engine calls finding a statement's plan before running it: SQL Server compiles, the others plan. Messages
/// `select` on it (`{planning, select, compiling {..} other {..}}`), so another language's words can agree with it.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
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
pub enum WriteLog {
    Unavailable,
    Wal,
    TransactionLog,
}

/// What a statement's reads are counted in: pages on most engines, rows examined on MySQL and MariaDB (the rows the
/// storage engine handed to the server). Messages `select` on it.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReadUnit {
    RowsRead,
    Pages,
    RowsExamined,
}

/// What the row count of a statement that writes means: the rows it touched, the rows it changed, or (where the engine
/// counts nothing else) the rows it returned.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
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

/// How the runs of one measurement ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunEnd {
    Normal,
    /// They were cancelled, or they ended with an error.
    Failed,
}

/// Counter semantics shared with the app. Optional facts describe support; a particular scan may still lack data. Its
/// words are message keys, said with [`i18n::t`]; a note's `{engine}` is the server's display name, including product
/// variants such as MariaDB.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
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
