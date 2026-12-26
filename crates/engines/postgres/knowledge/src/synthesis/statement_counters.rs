//! What the statement report has to know about PostgreSQL's `pg_stat_statements`.
use crate::{
    family::{statement_selection::Work, statement_texts::is_of_another_user},
    paged_capture::STATEMENTS,
    statements::{StatementOwner, guarded_sample_owner, parallel_workers},
};
use culprit_check_kit::statement_report::{self, CountedServer, DataFileWork};
use culprit_model::{
    EngineId, MeasurementScope, Result, WaitClass,
    native_counters::MAX_EXACT_COUNT,
    runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit, StatementCounter},
    t,
    waits::WaitStat,
    workload::ParallelWorkerCounts,
};
use culprit_protocol::StatementCounterSample;
use std::{collections::BTreeMap, convert::Infallible};

#[derive(Clone, Copy)]
pub struct Statements;
pub type CounterPoint<'a> = statement_report::CounterPoint<'a, Statements>;

impl CountedServer for Statements {
    const ENGINE: EngineId = crate::ID;
    const SOURCE: &'static str = STATEMENTS;
    const SCOPE: MeasurementScope = MeasurementScope::Database;
    const HAS_ROLE: bool = true;
    const PLANNING: Option<&'static str> = Some("postgres.planning-duration");
    type Statements = Work;
    type Owner<'a> = StatementOwner<'a>;
    type Costs = Infallible;

    fn owner(sample: &StatementCounterSample) -> Result<StatementOwner<'_>> {
        guarded_sample_owner(sample)
    }

    fn data_files(totals: &[StatementCounter]) -> DataFileWork {
        let hits = page_counter(totals, "postgres.shared-block-hits");
        let reads = page_counter(totals, "postgres.shared-block-reads");
        let all = hits.zip(reads).and_then(|(hits, reads)| hits.checked_add(reads));
        DataFileWork {
            physical_reads: reads.map(|reads| reads as f64),
            logical_reads: all.filter(|sum| *sum <= MAX_EXACT_COUNT).map(|sum| sum as f64),
            wait_ms: io_wait_ms(totals),
        }
    }

    fn data_file_wait(totals: &[StatementCounter]) -> Option<WaitStat> {
        let wait_ms = io_wait_ms(totals).filter(|ms| *ms > 0.0)?;
        Some(WaitStat {
            mechanism: None,
            category: Some(WaitClass::Io),
            wait_type: Some(t!("provider.postgres.wait.data_files")),
            wait_ms: Some(wait_ms),
            tasks: None,
        })
    }

    fn parallel_workers(totals: &[StatementCounter]) -> Option<ParallelWorkerCounts> {
        parallel_workers(totals)
    }

    fn is_text_of_another_user(context: &BTreeMap<String, String>) -> bool {
        is_of_another_user(context)
    }
}

fn page_counter(totals: &[StatementCounter], name: &str) -> Option<u64> {
    let key = RuntimeMetricKey::Native(name.into());
    let counter = totals.iter().find(|counter| counter.key == key)?;
    if !matches!(counter.unit, RuntimeMetricUnit::Pages { .. }) {
        return None;
    }
    let MeasurementValue::Integer(value) = &counter.total else { return None };
    value.exact_count()
}

fn io_wait_ms(totals: &[StatementCounter]) -> Option<f64> {
    let ms = |name: &str| -> Option<f64> {
        let key = RuntimeMetricKey::Native(name.into());
        let counter = totals.iter().find(|counter| counter.key == key)?;
        counter.total.exact_real().and_then(|value| counter.unit.milliseconds(value))
    };
    let shared = match (ms("postgres.shared-io-read-time"), ms("postgres.shared-io-write-time")) {
        (None, None) => None,
        (read, write) => Some(read.unwrap_or(0.0) + write.unwrap_or(0.0)),
    };
    shared
        .or_else(|| match (ms("postgres.io-read-time"), ms("postgres.io-write-time")) {
            (None, None) => None,
            (read, write) => Some(read.unwrap_or(0.0) + write.unwrap_or(0.0)),
        })
        .filter(|total| total.is_finite())
}

#[cfg(test)]
mod tests;
