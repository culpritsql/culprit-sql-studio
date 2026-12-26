//! What the statements of a server did, for its report: from saved counters like those of `pg_stat_statements` and the SQL
//! that belongs to them.
mod projection;
mod recorded;
mod window;
pub use projection::{Population, project_population};
pub use recorded::recorded;
pub use window::{CounterPoint, Definition, Definitions, Intervals};

use culprit_model::{
    EngineId, MeasurementScope, Result,
    i18n::Message,
    runtime_measurement::{MeasurementValue, RuntimeMetricKey, StatementCounter},
    waits::WaitStat,
    workload::ParallelWorkerCounts,
};
use culprit_protocol::{NativeReadContext, StatementCounterSample};

/// What only the engine knows about the counters that its server keeps.
pub trait CountedServer: Copy {
    const ENGINE: EngineId;
    /// Where the counters come from.
    const SOURCE: &'static str;
    /// What the server counts for: the whole database, or one node.
    const SCOPE: MeasurementScope;
    /// Whether a server can hold a copy of the database that nobody may write to. If so, a read has to say it.
    const HAS_ROLE: bool;
    /// The counter of the time that the server spent on plans.
    const PLANNING: Option<&'static str> = None;
    /// All rows of one read have the same one.
    type Owner<'a>: PartialEq;
    /// Work that only this engine counts.
    type Costs;

    /// An error if the sample can't be one of this engine.
    fn owner(sample: &StatementCounterSample) -> Result<Self::Owner<'_>>;
    fn data_files(_totals: &[StatementCounter]) -> DataFileWork {
        DataFileWork::default()
    }
    /// The wait for the data files, in the words of the report. `None` if it took no time that the server knows of.
    fn data_file_wait(_totals: &[StatementCounter]) -> Option<WaitStat> {
        None
    }
    fn costs(_totals: &[StatementCounter]) -> Option<Self::Costs> {
        None
    }
    /// What the reader calls the counters, if the name of their source doesn't say enough.
    fn source_label(_context: &NativeReadContext) -> Option<Message> {
        None
    }
    fn parallel_workers(_totals: &[StatementCounter]) -> Option<ParallelWorkerCounts> {
        None
    }
}

/// Each number is `None` if the server doesn't count it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DataFileWork {
    pub physical_reads: Option<f64>,
    pub logical_reads: Option<f64>,
    pub wait_ms: Option<f64>,
}

/// `None` above the largest number that the report can hold exactly.
pub fn exact_calls(sample: &StatementCounterSample) -> Option<u64> {
    let counter = sample.totals.iter().find(|counter| counter.key == RuntimeMetricKey::Executions)?;
    let MeasurementValue::Integer(value) = &counter.total else { return None };
    value.exact_count()
}
