//! Measured costs for a single qualified runtime population. The caller authenticates
//! membership, disjoint periods and source-scoped definition references.
use super::{
    CollectedAnalysisLimit, CollectedAnalysisLimitation, CollectedQueryRuntimeTotals, CollectedRuntimeTimeTotal,
    LimitedPart,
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
        family::{RecordedWork, UnreadWork, longer},
        share::{OmittedStatements, WorkMeasure},
    },
};
use std::collections::{BTreeMap, BTreeSet};

pub mod window;

pub struct CapturedTotals {
    executions: u128,
    failed: Option<u64>,
    /// Without the runs, which are counted exactly above. Waits are recorded on their own, so [`Self::with_waits`]
    /// supplies them.
    work: RecordedWork,
    queries: BTreeSet<String>,
    /// The most queries that a single interval had. It can have more of them than it lists.
    most_queries: u64,
}

/// The waits of some statements. A kind of wait without all its numbers isn't known, but the others are.
#[derive(Clone, Debug, PartialEq)]
pub struct CountedWaits {
    pub recorded: RecordedWaits,
    pub unread: Vec<UnreadWork>,
}

pub struct RuntimeDenominator {
    pub executions: f64,
    /// At least that much, if some rows had no number for it.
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
            failed: Some(0),
            work: RecordedWork { totals: recorded, ..RecordedWork::nothing() },
            queries: BTreeSet::new(),
            most_queries: 0,
        };
        let mut unread = UnreadNumbers::default();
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
            let work = &mut totals.work;
            unread.rows = unread.rows.saturating_add(1);
            let (duration, cpu) = (row.metric(&RuntimeMetricKey::Duration), row.metric(&RuntimeMetricKey::CpuTime));
            unread.add(WorkMeasure::Elapsed, &mut work.elapsed_ms, duration, n, milliseconds);
            unread.add(WorkMeasure::Cpu, &mut work.cpu_ms, cpu, n, milliseconds);
            let longest_run = longest(row.metric(&RuntimeMetricKey::Duration));
            work.longest_ms = longer(work.longest_ms, longest_run);
            match rules.run_end(&row.key.native) {
                Some(RunEnd::Normal) => work.longest_normal_ms = longer(work.longest_normal_ms, longest_run),
                Some(RunEnd::Failed) => totals.failed = totals.failed.and_then(|failed| failed.checked_add(n)),
                None => (work.longest_normal_ms, totals.failed) = (None, None),
            }
            let recorded = &mut work.totals;
            let pages = |value, unit| rules.count(value, unit);
            let (logical, physical) =
                (row.metric(&RuntimeMetricKey::LogicalReads), row.metric(&RuntimeMetricKey::PhysicalReads));
            unread.add(WorkMeasure::Rows, &mut recorded.rows, row.metric(&RuntimeMetricKey::Rows), n, counted);
            unread.add(WorkMeasure::LogicalReads, &mut recorded.logical_reads, logical, n, pages);
            unread.add(WorkMeasure::PhysicalReads, &mut recorded.physical_reads, physical, n, pages);
            let (log, temporary) =
                (row.metric(&RuntimeMetricKey::LogBytes), row.metric(&RuntimeMetricKey::TemporaryBlocksWritten));
            unread.add(WorkMeasure::LogBytes, &mut recorded.log_bytes, log, n, bytes);
            unread.add(WorkMeasure::TemporaryBytes, &mut recorded.temporary_bytes, temporary, n, bytes);
            let Some(query_id) = row.key.references.query.as_ref().and_then(|query| query.definition_id.as_deref())
            else {
                return Ok(None);
            };
            totals.queries.insert(query_id.to_owned());
        }
        totals.work.unread = unread.beside_known_ones();
        totals.most_queries = totals.queries.len() as u64;
        Ok(Some(totals))
    }

    /// The same with the statements of which the read has only the sum. Call it after [`Self::with_waits`].
    pub fn with_unlisted(mut self, rest: Option<&OmittedStatements>) -> Self {
        let Some(rest) = rest else { return self };
        self.executions = self.executions.saturating_add(rest.work.calls as u128);
        let failed = self.failed.zip(rest.work.failed_calls);
        self.failed = failed.and_then(|(own, rest)| own.checked_add(rest as u64));
        self.work.add(&rest.work);
        self.most_queries = self.most_queries.saturating_add(u64::from(rest.statements));
        self
    }

    /// The waits of the same statements, or `None` when they aren't all known.
    pub fn with_waits(mut self, waits: Option<CountedWaits>) -> Self {
        let work = &mut self.work;
        work.totals.waits = waits.map(|waits| {
            work.unread.extend(waits.unread);
            waits.recorded
        });
        work.unread.sort_by_key(|one| one.measure);
        self
    }

    pub fn is_empty(&self) -> bool {
        self.executions == 0
    }

    /// A time denominator may be unavailable even while the exact wire count survives.
    pub fn denominator(&self) -> Option<RuntimeDenominator> {
        let RecordedWork { calls, cpu_ms, mut totals, unread, .. } = self.work()?;
        // Whoever takes these totals adds the kinds of waits up, so one that isn't all there withholds them.
        totals.waits.take_if(|_| unread.iter().any(|one| matches!(one.measure, WorkMeasure::Wait { .. })));
        Some(RuntimeDenominator {
            executions: calls,
            time_ms: self.work.at_least(WorkMeasure::Elapsed)?.known,
            cpu_ms,
            query_count: self.query_count() as f64,
            recorded: totals,
        })
    }

    /// The same as the work of these statements. `None` when there were too many runs to count exactly.
    pub fn work(&self) -> Option<RecordedWork> {
        (self.executions <= u128::from(MAX_EXACT_COUNT)).then(|| RecordedWork {
            calls: self.executions as f64,
            failed_calls: self.failed.map(|failed| failed as f64),
            ..self.work.clone()
        })
    }

    /// Call only after exact native-window compatibility and disjoint-interval admission.
    pub fn merge_disjoint(&mut self, other: Self) -> Result<()> {
        self.executions = self
            .executions
            .checked_add(other.executions)
            .ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
        self.failed = self.failed.zip(other.failed).and_then(|(own, other)| own.checked_add(other));
        self.work.add(&other.work);
        self.queries.extend(other.queries);
        self.most_queries = self.most_queries.max(other.most_queries);
        Ok(())
    }

    /// At least that many, if an interval doesn't list all of its queries.
    fn query_count(&self) -> u64 {
        self.most_queries.max(self.queries.len() as u64)
    }

    pub fn report(&self) -> CollectedQueryRuntimeTotals {
        let time = |value: Option<f64>| match value {
            Some(total_ms) => CollectedRuntimeTimeTotal::Complete { total_ms },
            None => CollectedRuntimeTimeTotal::Incomplete,
        };
        CollectedQueryRuntimeTotals {
            executions: self.executions.to_string(),
            query_identities: self.query_count().to_string(),
            duration: time(self.work.elapsed_ms),
            cpu: time(self.work.cpu_ms),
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
#[derive(Clone, Copy, Default)]
pub struct MeasurementRules {
    page_bytes: Option<u32>,
    run_end: Option<fn(&str, &str) -> Option<RunEnd>>,
}

impl MeasurementRules {
    pub fn for_engine(owner: crate::Engine) -> Self {
        Self::of(owner.spec())
    }

    pub fn of(profile: &crate::Profile) -> Self {
        let page_bytes = match profile.statement_metrics().reads {
            crate::statement_metrics::ReadUnit::Pages => profile.page_size_kb().and_then(|kb| kb.checked_mul(1024)),
            _ => None,
        };
        Self { page_bytes, run_end: profile.reporting.statement_metrics.statement_history }
    }

    /// How the runs of a measurement ended. `None` if the engine doesn't split its measurements by that.
    pub fn run_end(self, measurement: &NativeIdentity) -> Option<RunEnd> {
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
                limitations
                    .push(CollectedAnalysisLimitation::of_row(record_id, CollectedAnalysisLimit::MetricNotProjected));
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
                    Some(LimitedPart::Query(id.into())),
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
        limitations.push(CollectedAnalysisLimitation::of_row(record_id, CollectedAnalysisLimit::CounterPrecision));
    }
    part
}

/// The rows of a source that have a measure without a number for it.
#[derive(Default)]
struct UnreadNumbers {
    /// All rows with runs.
    rows: u32,
    of: BTreeMap<WorkMeasure, UnreadWork>,
}

impl UnreadNumbers {
    /// Adds one row to a total. From the first row without a number on, the total is unknown, and what the others add up
    /// to is kept here. A measure that a row doesn't have at all is one that the source doesn't have.
    fn add(
        &mut self,
        measure: WorkMeasure,
        total: &mut Option<f64>,
        metric: Option<&RuntimeMetric>,
        n: u64,
        convert: impl Fn(f64, RuntimeMetricUnit) -> Option<f64>,
    ) {
        let has_number = metric.is_none_or(|metric| metric.average.is_some());
        let known = self.of.get(&measure).map(|one| one.known).or(*total);
        let known = if has_number { optional_total(known, metric, n, convert) } else { known };
        let rows = self.of.remove(&measure).map_or(0, |one| one.rows).saturating_add(u32::from(!has_number));
        *total = known.filter(|_| rows == 0);
        if let Some(known) = known.filter(|_| rows > 0) {
            self.of.insert(measure, UnreadWork { measure, rows, known });
        }
    }

    /// Without the measures that no row has a number for. A source has such a column when its version doesn't fill it.
    fn beside_known_ones(self) -> Vec<UnreadWork> {
        self.of.into_values().filter(|one| one.rows < self.rows).collect()
    }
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
    limitations.push(CollectedAnalysisLimitation::of_row(record_id, reason));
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
