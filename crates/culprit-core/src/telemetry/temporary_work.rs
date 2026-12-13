//! Project declared native counter meanings without inventing intervals, byte amounts or provider identities.
use super::{Result, RuntimeMeasurement};
use crate::StatementTemporaryWork;
#[cfg(test)]
use culprit_model::runtime_measurement::{RuntimeMetricKey, RuntimeMetricUnit};
use culprit_protocol::StatementCounterSample;

/// Project a single already-qualified native runtime population. The caller owns source, interval, definition
/// and epoch membership; this function neither joins captures nor differences cumulative counters.
///
/// Every contributing fragment must declare page-based temporary-space averages. Missing fragments, byte-only
/// representations and incompatible page sizes withhold the projection rather than turn a partial sum into a
/// complete one. Native zero averages remain measured zero; zero executions establish no space observation.
pub fn runtime_temporary_space<'a>(
    rows: impl IntoIterator<Item = &'a RuntimeMeasurement>,
    source: &str,
) -> Option<StatementTemporaryWork> {
    culprit_model::derived_diagnosis::runtime::runtime_temporary_space(rows, source).map(Into::into)
}

pub fn statement_temporary_work(sample: &StatementCounterSample, source: &str) -> Result<Vec<StatementTemporaryWork>> {
    Ok(sample.temporary_work(source)?.into_iter().map(Into::into).collect())
}

#[cfg(test)]
mod runtime_tests;
#[cfg(test)]
mod tests;
