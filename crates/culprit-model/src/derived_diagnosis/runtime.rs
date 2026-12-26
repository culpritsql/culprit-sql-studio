//! Measured costs for a single qualified runtime population. The caller authenticates
//! membership, disjoint periods and source-scoped definition references.
use super::{
    CollectedAnalysisLimit, CollectedAnalysisLimitation, CollectedQueryRuntimeTotals, CollectedRuntimeTimeTotal,
};
use crate::{
    NativeIdentity, Result, TelemetryInterval,
    error_detail::DeliveryProblem,
    locate_error,
    native_counters::MAX_EXACT_COUNT,
    period::PeriodStats,
    runtime_measurement::{
        MeasurementValue, RuntimeMeasurement, RuntimeMetric, RuntimeMetricKey, RuntimeMetricUnit,
        RuntimePageStatistics, StatementReferences,
    },
    statement_metrics::RunEnd,
    workload::{
        RecordedTotals, RecordedWaits, StatementOrigin, StatementTemporaryWork,
        family::{RecordedWork, WorkExtent, longer},
    },
};
use std::collections::BTreeSet;

pub mod window;

pub struct CapturedTotals {
    executions: u128,
    time_ms: Option<f64>,
    cpu_ms: Option<f64>,
    longest_ms: Option<f64>,
    longest_normal_ms: Option<f64>,
    failed: Option<u64>,
    /// Waits are recorded on their own, so [`Self::with_waits`] supplies them.
    recorded: RecordedTotals,
    queries: BTreeSet<String>,
}

pub struct RuntimeDenominator {
    pub executions: f64,
    pub time_ms: f64,
    pub cpu_ms: Option<f64>,
    pub query_count: f64,
    pub recorded: RecordedTotals,
}

impl CapturedTotals {
    /// Include the cost of a missing definition body. A broken reference withholds the
    /// entire denominator, even when the fragment reports zero executions.
    pub fn from_measurements<'a, P: 'a>(
        interval: &TelemetryInterval,
        rows: impl IntoIterator<Item = &'a RuntimeMeasurement<P>> + Clone,
        rules: MeasurementRules,
        mut origin: impl FnMut(&StatementReferences) -> Result<Option<StatementOrigin>>,
    ) -> Result<Option<Self>> {
        if rows.clone().into_iter().any(|row| !row.key.references.is_resolved()) {
            return Ok(None);
        }
        // No shared name of a measure stands for these two yet.
        let recorded = RecordedTotals { waits: None, planning_ms: None, io_ms: None, ..RecordedTotals::nothing() };
        let mut totals = Self {
            executions: 0,
            time_ms: Some(0.0),
            cpu_ms: Some(0.0),
            longest_ms: Some(0.0),
            longest_normal_ms: Some(0.0),
            failed: Some(0),
            recorded,
            queries: BTreeSet::new(),
        };
        for row in rows {
            if origin(&row.key.references)?.is_some_and(StatementOrigin::excludes_application_work) {
                continue;
            }
            let n = row.executions.get();
            let Some(count) = totals.executions.checked_add(u128::from(n)) else {
                return Ok(None);
            };
            totals.executions = count;
            if n == 0 {
                continue;
            }
            if !valid_bounds(row, interval)? {
                return Ok(None);
            }
            totals.time_ms = optional_total(totals.time_ms, row.metric(&RuntimeMetricKey::Duration), n, milliseconds);
            totals.cpu_ms = optional_total(totals.cpu_ms, row.metric(&RuntimeMetricKey::CpuTime), n, milliseconds);
            let longest_run = longest(row.metric(&RuntimeMetricKey::Duration));
            totals.longest_ms = longer(totals.longest_ms, longest_run);
            match rules.run_end(&row.key.native) {
                Some(RunEnd::Normal) => totals.longest_normal_ms = longer(totals.longest_normal_ms, longest_run),
                Some(RunEnd::Failed) => totals.failed = totals.failed.and_then(|failed| failed.checked_add(n)),
                None => (totals.longest_normal_ms, totals.failed) = (None, None),
            }
            let recorded = &mut totals.recorded;
            let pages = |value, unit| rules.count(value, unit);
            let (logical, physical) =
                (row.metric(&RuntimeMetricKey::LogicalReads), row.metric(&RuntimeMetricKey::PhysicalReads));
            recorded.rows = optional_total(recorded.rows, row.metric(&RuntimeMetricKey::Rows), n, counted);
            recorded.logical_reads = optional_total(recorded.logical_reads, logical, n, pages);
            recorded.physical_reads = optional_total(recorded.physical_reads, physical, n, pages);
            let (log, temporary) =
                (row.metric(&RuntimeMetricKey::LogBytes), row.metric(&RuntimeMetricKey::TemporaryBlocksWritten));
            recorded.log_bytes = optional_total(recorded.log_bytes, log, n, bytes);
            recorded.temporary_bytes = optional_total(recorded.temporary_bytes, temporary, n, bytes);
            let Some(query_id) = row.key.references.query.as_ref().and_then(|query| query.definition_id.as_deref())
            else {
                return Ok(None);
            };
            totals.queries.insert(query_id.to_owned());
        }
        Ok(Some(totals))
    }

    /// The waits of the same statements, or `None` when they aren't all known.
    pub fn with_waits(mut self, waits: Option<RecordedWaits>) -> Self {
        self.recorded.waits = waits;
        self
    }

    pub fn is_empty(&self) -> bool {
        self.executions == 0
    }

    /// A time denominator may be unavailable even while the exact wire count survives.
    pub fn denominator(&self) -> Option<RuntimeDenominator> {
        if self.executions > u128::from(MAX_EXACT_COUNT) {
            return None;
        }
        Some(RuntimeDenominator {
            executions: self.executions as f64,
            time_ms: self.time_ms?,
            cpu_ms: self.cpu_ms,
            query_count: self.queries.len() as f64,
            recorded: self.recorded.clone(),
        })
    }

    /// The same as the work of these statements. `None` when there were too many runs to count exactly.
    pub fn work(&self) -> Option<RecordedWork> {
        (self.executions <= u128::from(MAX_EXACT_COUNT)).then(|| RecordedWork {
            extent: WorkExtent::Exact,
            calls: self.executions as f64,
            elapsed_ms: self.time_ms,
            longest_ms: self.longest_ms,
            longest_normal_ms: self.longest_normal_ms,
            failed_calls: self.failed.map(|failed| failed as f64),
            cpu_ms: self.cpu_ms,
            totals: self.recorded.clone(),
        })
    }

    /// Call only after exact native-window compatibility and disjoint-interval admission.
    pub fn merge_disjoint(&mut self, other: Self) -> Result<()> {
        self.executions = self
            .executions
            .checked_add(other.executions)
            .ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
        self.time_ms = finite_sum(self.time_ms, other.time_ms);
        self.cpu_ms = finite_sum(self.cpu_ms, other.cpu_ms);
        self.longest_ms = longer(self.longest_ms, other.longest_ms);
        self.longest_normal_ms = longer(self.longest_normal_ms, other.longest_normal_ms);
        self.failed = self.failed.zip(other.failed).and_then(|(own, other)| own.checked_add(other));
        self.recorded.add(&other.recorded);
        self.queries.extend(other.queries);
        Ok(())
    }

    pub fn report(&self) -> CollectedQueryRuntimeTotals {
        let time = |value: Option<f64>| match value {
            Some(total_ms) => CollectedRuntimeTimeTotal::Complete { total_ms },
            None => CollectedRuntimeTimeTotal::Incomplete,
        };
        CollectedQueryRuntimeTotals {
            executions: self.executions.to_string(),
            query_identities: self.queries.len().to_string(),
            duration: time(self.time_ms),
            cpu: time(self.cpu_ms),
        }
    }
}

/// An execution-weighted period. An extreme survives only when all contributing parts measured it.
struct PeriodAccumulator {
    stats: PeriodStats,
    executions: u64,
    complete_min: bool,
    complete_max: bool,
}

impl PeriodAccumulator {
    fn empty() -> Self {
        Self { stats: PeriodStats::measured(0.0, 0.0), executions: 0, complete_min: true, complete_max: true }
    }

    fn record(&mut self, executions: u64, part: PeriodStats) -> Option<()> {
        self.executions = self.executions.checked_add(executions).filter(|count| *count <= MAX_EXACT_COUNT)?;
        self.complete_min &= part.min_ms.is_some();
        self.complete_max &= part.max_ms.is_some();
        self.stats.add(&part);
        self.stats.total_ms?;
        Some(())
    }

    fn finish(mut self) -> PeriodStats {
        if !self.complete_min {
            self.stats.min_ms = None;
        }
        if !self.complete_max {
            self.stats.max_ms = None;
        }
        self.stats
    }
}

/// What the engine says about its measurements.
///
/// Native read counts keep the engine's unit. A byte total is not a read count,
/// and explicit pages must agree with the database owner's page size. By default only plain counts are read.
#[derive(Clone, Copy)]
pub struct MeasurementRules {
    page_bytes: Option<u32>,
    run_end: Option<fn(&str, &str) -> Option<RunEnd>>,
}

impl Default for MeasurementRules {
    fn default() -> Self {
        Self { page_bytes: None, run_end: None }
    }
}

impl MeasurementRules {
    pub fn for_engine(owner: crate::Engine) -> Self {
        let profile = owner.spec();
        let page_bytes = match profile.statement_metrics().reads {
            crate::statement_metrics::ReadUnit::Pages => profile.page_size_kb().and_then(|kb| kb.checked_mul(1024)),
            _ => None,
        };
        Self { page_bytes, run_end: profile.reporting.statement_metrics.statement_history }
    }

    fn run_end(self, measurement: &NativeIdentity) -> Option<RunEnd> {
        let run_end = self.run_end?;
        measurement.qualifiers.iter().find_map(|(name, value)| run_end(name, value))
    }

    fn count(self, value: f64, unit: RuntimeMetricUnit) -> Option<f64> {
        match unit {
            RuntimeMetricUnit::Count => Some(value),
            RuntimeMetricUnit::Pages { bytes_per_page } if self.page_bytes == Some(bytes_per_page) => Some(value),
            _ => None,
        }
    }
}

pub struct RuntimeSummary {
    pub stats: PeriodStats,
    pub cpu: Option<f64>,
    pub rows: Option<f64>,
    pub logical_reads: Option<f64>,
    pub physical_reads: Option<f64>,
    pub first: Option<String>,
    pub last: Option<String>,
    pub stddev: Option<f64>,
}

impl RuntimeSummary {
    /// Recombine already projected query or plan periods without rounding a count.
    pub fn combine(parts: impl IntoIterator<Item = (f64, f64, Option<f64>, Option<f64>)>) -> Option<PeriodStats> {
        let mut period = PeriodAccumulator::empty();
        for (executions, time, min, max) in parts {
            if !executions.is_finite()
                || executions < 0.0
                || executions.fract() != 0.0
                || executions > MAX_EXACT_COUNT as f64
                || !time.is_finite()
                || time < 0.0
            {
                return None;
            }
            period.record(
                executions as u64,
                PeriodStats { min_ms: min, max_ms: max, ..PeriodStats::measured(executions, time) },
            )?;
        }
        Some(period.finish())
    }

    pub fn aggregate<'a, P: 'a>(
        interval: &TelemetryInterval,
        id: &str,
        fragments: impl ExactSizeIterator<Item = (Option<&'a str>, &'a RuntimeMeasurement<P>)>,
        rules: MeasurementRules,
        limitations: &mut Vec<CollectedAnalysisLimitation>,
    ) -> Result<Option<Self>> {
        let mut period = PeriodAccumulator::empty();
        let (mut cpu, mut rows) = (Some(0.0), Some(0.0));
        let (mut logical_reads, mut physical_reads) = (Some(0.0), Some(0.0));
        let (mut first, mut last) = (None, None);
        let (mut has_first, mut has_last) = (true, true);
        let multiple = fragments.len() > 1;
        let mut stddev = None;
        for (record_id, row) in fragments {
            let Some(n) = row.executions.exact_count() else {
                return omitted(record_id, CollectedAnalysisLimit::CounterPrecision, limitations);
            };
            if n == 0 {
                continue;
            }
            let Some(duration) = row.metric(&RuntimeMetricKey::Duration) else {
                return omitted(record_id, CollectedAnalysisLimit::DurationUnavailable, limitations);
            };
            let Some(mean) = duration.average.and_then(|value| duration.unit.milliseconds(value)) else {
                return omitted(record_id, CollectedAnalysisLimit::DurationUnavailable, limitations);
            };
            if !valid_bounds(row, interval)? {
                return omitted(record_id, CollectedAnalysisLimit::RuntimeBounds, limitations);
            }
            let part = measured_period(duration, n, mean, record_id, limitations);
            if period.record(n, part).is_none() {
                return omitted(record_id, CollectedAnalysisLimit::CounterPrecision, limitations);
            }
            cpu = optional_total(cpu, row.metric(&RuntimeMetricKey::CpuTime), n, milliseconds);
            rows = optional_total(rows, row.metric(&RuntimeMetricKey::Rows), n, counted);
            let count = |value, unit| rules.count(value, unit);
            logical_reads = optional_total(logical_reads, row.metric(&RuntimeMetricKey::LogicalReads), n, count);
            physical_reads = optional_total(physical_reads, row.metric(&RuntimeMetricKey::PhysicalReads), n, count);
            if let Some(value) = duration.standard_deviation {
                stddev = duration.unit.milliseconds(value);
            }
            has_first &= row.first_execution_at.is_some();
            has_last &= row.last_execution_at.is_some();
            first = extreme(first, row.first_execution_at.as_deref(), true)?;
            last = extreme(last, row.last_execution_at.as_deref(), false)?;
            if row.metrics.iter().any(|metric| match metric.key {
                RuntimeMetricKey::Duration | RuntimeMetricKey::TemporaryStorage => false,
                RuntimeMetricKey::CpuTime => cpu.is_none(),
                RuntimeMetricKey::Rows => rows.is_none(),
                RuntimeMetricKey::LogicalReads => logical_reads.is_none(),
                RuntimeMetricKey::PhysicalReads => physical_reads.is_none(),
                _ => true,
            }) {
                limitations.push(CollectedAnalysisLimitation::new(
                    record_id.map(str::to_owned),
                    CollectedAnalysisLimit::MetricNotProjected,
                ));
            }
        }
        if period.executions == 0 {
            return Ok(None);
        }
        // The native standard deviation does not declare population/sample conventions. Multiple fragments therefore
        // preserve their individual spread in the native inputs instead of inventing a pooled variance.
        if multiple {
            if stddev.is_some() {
                limitations.push(CollectedAnalysisLimitation::new(
                    Some(id.into()),
                    CollectedAnalysisLimit::MetricNotProjected,
                ));
            }
            stddev = None;
        }
        Ok(Some(Self {
            stats: period.finish(),
            cpu,
            rows,
            logical_reads,
            physical_reads,
            first: has_first.then_some(first).flatten(),
            last: has_last.then_some(last).flatten(),
            stddev,
        }))
    }
}

impl<P> RuntimeMeasurement<P> {
    /// How long all executions of this row took together, as far as the source says it.
    pub fn total_time_ms(&self) -> Option<f64> {
        optional_total(Some(0.0), self.metric(&RuntimeMetricKey::Duration), self.executions.get(), milliseconds)
    }
}

fn measured_period(
    duration: &RuntimeMetric,
    executions: u64,
    mean_ms: f64,
    record_id: Option<&str>,
    limitations: &mut Vec<CollectedAnalysisLimitation>,
) -> PeriodStats {
    let measured = |value: &MeasurementValue| duration.unit.milliseconds(value.exact_real()?);
    let mut part = PeriodStats::measured(executions as f64, mean_ms * executions as f64);
    part.min_ms = duration.minimum.as_ref().and_then(measured);
    part.max_ms = duration.maximum.as_ref().and_then(measured);
    if duration.minimum.is_some() && part.min_ms.is_none() || duration.maximum.is_some() && part.max_ms.is_none() {
        limitations.push(CollectedAnalysisLimitation::new(
            record_id.map(str::to_owned),
            CollectedAnalysisLimit::CounterPrecision,
        ));
    }
    part
}

fn optional_total(
    total: Option<f64>,
    metric: Option<&RuntimeMetric>,
    n: u64,
    convert: impl Fn(f64, RuntimeMetricUnit) -> Option<f64>,
) -> Option<f64> {
    if n > MAX_EXACT_COUNT {
        return None;
    }
    let metric = metric?;
    let value = total? + convert(metric.average?, metric.unit)? * n as f64;
    value.is_finite().then_some(value)
}

fn longest(duration: Option<&RuntimeMetric>) -> Option<f64> {
    let duration = duration?;
    duration.unit.milliseconds(duration.maximum.as_ref()?.exact_real()?)
}

fn valid_bounds<P>(row: &RuntimeMeasurement<P>, interval: &TelemetryInterval) -> Result<bool> {
    let (from, until) = (time(&interval.from)?, time(&interval.until)?);
    let first = row.first_execution_at.as_deref().map(time).transpose()?;
    let last = row.last_execution_at.as_deref().map(time).transpose()?;
    Ok(first.is_none_or(|at| from <= at && at <= until)
        && last.is_none_or(|at| from <= at && at <= until)
        && match (first, last) {
            (Some(first), Some(last)) => first <= last,
            _ => true,
        })
}

fn extreme(current: Option<String>, next: Option<&str>, minimum: bool) -> Result<Option<String>> {
    Ok(match (current, next) {
        (Some(current), Some(next)) => {
            if (time(next)? < time(&current)?) == minimum {
                Some(next.into())
            } else {
                Some(current)
            }
        }
        (current, None) => current,
        (None, Some(next)) => Some(next.into()),
    })
}

fn time(value: &str) -> Result<chrono::DateTime<chrono::Utc>> {
    crate::parse_utc_instant(value).map_err(|_| locate_error!(DeliveryProblem::Integrity.error()))
}

fn omitted<T>(
    record_id: Option<&str>,
    reason: CollectedAnalysisLimit,
    limitations: &mut Vec<CollectedAnalysisLimitation>,
) -> Result<Option<T>> {
    limitations.push(CollectedAnalysisLimitation::new(record_id.map(str::to_owned), reason));
    Ok(None)
}

fn milliseconds(value: f64, unit: RuntimeMetricUnit) -> Option<f64> {
    unit.milliseconds(value)
}

fn counted(value: f64, unit: RuntimeMetricUnit) -> Option<f64> {
    (unit == RuntimeMetricUnit::Count).then_some(value)
}

fn bytes(value: f64, unit: RuntimeMetricUnit) -> Option<f64> {
    match unit {
        RuntimeMetricUnit::Bytes => Some(value),
        RuntimeMetricUnit::Pages { bytes_per_page } => Some(value * f64::from(bytes_per_page)),
        _ => None,
    }
}

fn finite_sum(a: Option<f64>, b: Option<f64>) -> Option<f64> {
    a.zip(b).map(|(a, b)| a + b).filter(|value| value.is_finite())
}

/// Project a single already-qualified native runtime population. The caller owns source, interval, definition
/// and epoch membership; this function neither joins captures nor differences cumulative counters.
///
/// Every contributing fragment must declare page-based temporary-space averages. Missing fragments, byte-only
/// representations and incompatible page sizes withhold the projection rather than turn a partial sum into a
/// complete one. Native zero averages remain measured zero; zero executions establish no space observation.
pub fn runtime_temporary_space<'a, P: RuntimePageStatistics + 'a>(
    rows: impl IntoIterator<Item = &'a RuntimeMeasurement<P>>,
    source: &str,
) -> Option<StatementTemporaryWork> {
    if !StatementTemporaryWork::valid_source(source) {
        return None;
    }
    let mut executions = 0u64;
    let mut page_bytes = None;
    let mut usage_pages_total = 0.0;
    for row in rows {
        if !row.is_valid() {
            return None;
        }
        let n = row.executions.exact_count()?;
        executions = executions.checked_add(n).filter(|count| *count <= MAX_EXACT_COUNT)?;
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

#[cfg(test)]
mod temporary_work_tests;
#[cfg(test)]
mod tests;
