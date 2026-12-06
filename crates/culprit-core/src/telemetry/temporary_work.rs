//! Project declared native counter meanings without inventing intervals, byte amounts or provider identities.
use super::{Result, RuntimeMeasurement, RuntimeMetricKey, RuntimeMetricUnit, StatementCounterSample};
use crate::StatementTemporaryWork;
use crate::telemetry::valid_key;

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
    const MAX_EXACT_EXECUTIONS: u64 = 1 << 53;
    if !valid_key(source) || source.trim().is_empty() {
        return None;
    }
    let mut executions = 0u64;
    let mut page_bytes = None;
    let mut usage_pages_total = 0.0;
    for row in rows {
        if !row.is_valid() {
            return None;
        }
        let n = row.executions.parse::<u64>().ok()?;
        executions = executions.checked_add(n).filter(|count| *count <= MAX_EXACT_EXECUTIONS)?;
        if n == 0 {
            continue;
        }
        let metric = row.metric(&RuntimeMetricKey::TemporaryStorage)?;
        let RuntimeMetricUnit::Pages { bytes_per_page } = metric.unit else { return None };
        if page_bytes.is_some_and(|previous| previous != bytes_per_page) {
            return None;
        }
        page_bytes = Some(bytes_per_page);
        usage_pages_total += metric.average? * n as f64;
        if !usage_pages_total.is_finite() {
            return None;
        }
    }
    let work =
        StatementTemporaryWork::SpaceUsage { source: source.into(), bytes_per_page: page_bytes?, usage_pages_total };
    work.is_valid().then_some(work)
}

pub fn statement_temporary_work(sample: &StatementCounterSample, source: &str) -> Result<Vec<StatementTemporaryWork>> {
    Ok(sample.temporary_work(source)?.into_iter().map(Into::into).collect())
}

#[cfg(test)]
mod runtime_tests;
#[cfg(test)]
mod tests;
