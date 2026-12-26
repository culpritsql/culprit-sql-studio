//! Native fraction inputs are aggregate context, never a pressure grade, interval rate or query culprit.
use culprit_model::{Metric, Result, format, locate_error, t};
use culprit_model::{
    coverage::{SourceOutcome, SourceState},
    native_counters::{CounterRatioIssue, CounterRatioKind, NativeCounterRatio, NativeCounterSet},
    time::ObservationBounds,
};
use culprit_mssql_portable::reports::performance::{CounterRatioEntry, CounterRatioReport};
use culprit_protocol::{own_rows::HostRow, saved_report::OwnRead};

use crate::facts::snapshot::FactIn;

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.counter_ratios.title"));

pub const MAX_COUNTER_RATIO_ENTRIES: usize = 16;

pub fn explain<'a>(
    samples: impl IntoIterator<Item = &'a NativeCounterSet>,
    source: Option<&SourceOutcome>,
    read_complete: bool,
) -> Result<CounterRatioReport> {
    let mut keys = std::collections::BTreeSet::new();
    let mut ratios = RatioSummary::default();
    for sample in samples {
        if keys.len() == culprit_protocol::CollectionBudget::upper_limits().max_snapshot_rows as usize
            || !sample.is_valid()
        {
            return Err(locate_error!(invalid()));
        }
        let key = sample.key()?;
        ratios.observe(sample, &key);
        if !keys.insert(key) {
            return Err(locate_error!(invalid()));
        }
    }
    let native_source = (!keys.is_empty()).then_some(crate::read_sources::resources::PERFORMANCE_COUNTERS.id);
    if !culprit_model::coverage::consistent_source(source, native_source) {
        return Err(locate_error!(invalid()));
    }
    Ok(ratios.report(source, read_complete))
}

/// The ratios of one capture. The report is about this source only.
pub fn explain_captured<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<CounterRatioReport> {
    let bounds = ObservationBounds::new(&read.context.observed_from, &read.context.observed_until)
        .ok_or_else(|| locate_error!(invalid()))?;
    let mut samples = Vec::with_capacity(read.rows.len());
    for row in &read.rows {
        let sample = super::report::counter_set(row)?;
        if sample.ratios.iter().any(|ratio| ratio.observed_at.as_deref().is_some_and(|at| !bounds.contains(at))) {
            return Err(locate_error!(invalid()));
        }
        samples.push(sample);
    }
    explain(samples, Some(&read.only_outcome()?), read.is_complete())
}

/// Both ratio-only reads and counter reports validate their complete input before publishing.
#[derive(Default)]
pub(super) struct RatioSummary {
    entries: Vec<CounterRatioEntry>,
    observed: usize,
}

impl RatioSummary {
    pub(super) fn observe(&mut self, sample: &NativeCounterSet, key: &str) {
        self.observed += sample.ratios.len();
        for ratio in sample.ratios.iter().take(MAX_COUNTER_RATIO_ENTRIES - self.entries.len()) {
            self.entries.push(entry(sample, ratio, key));
        }
    }

    pub(super) fn embedded(
        self,
        source: Option<&SourceOutcome>,
        read_complete: bool,
    ) -> Option<Box<CounterRatioReport>> {
        (self.observed != 0).then(|| Box::new(self.report(source, read_complete)))
    }

    fn report(self, source: Option<&SourceOutcome>, read_complete: bool) -> CounterRatioReport {
        let Self { observed, entries } = self;
        let limited = observed > entries.len();
        let mut limitations = vec![
            t!("view.counter_ratios.limit.scope"),
            t!("view.counter_ratios.limit.aggregate"),
            t!("view.counter_ratios.limit.cause"),
        ];
        if !read_complete {
            limitations.push(t!("view.counter_ratios.limit.read"));
        }
        if limited {
            limitations.push(t!("view.counter_ratios.limit.presentation"));
        }
        CounterRatioReport {
            source_state: source.map(|source| source.state),
            source_reason: source.and_then(SourceOutcome::report_reason),
            read_complete,
            declared_ratios: observed as u32,
            presented_ratios: entries.len() as u32,
            entries_limited: limited,
            title: REPORT_TITLE.display(),
            summary: if !read_complete
                || source.is_some_and(|source| matches!(source.state, SourceState::Partial | SourceState::Unavailable))
            {
                t!("view.counter_ratios.summary.partial")
            } else if entries.is_empty() {
                t!("view.counter_ratios.summary.absent")
            } else {
                t!("view.counter_ratios.summary.observed")
            },
            limitations,
            entries,
        }
    }
}

fn invalid() -> culprit_model::Error {
    culprit_model::Error::invalid(t!("view.counter_ratios.invalid"))
}

fn entry(sample: &NativeCounterSet, ratio: &NativeCounterRatio, key: &str) -> CounterRatioEntry {
    let issues = ratio.issues(sample);
    let input = |key: Option<&str>| key.and_then(|key| sample.counters.iter().find(|counter| counter.key == key));
    let gap = |key: Option<&str>| key.and_then(|key| sample.ratio_gaps.iter().find(|gap| gap.key == key));
    let raw = |key: Option<&str>| {
        input(key)
            .and_then(|counter| counter.value.integer())
            .map(|value| value.to_string())
            .or_else(|| gap(key).map(|gap| gap.raw_value.clone()))
    };
    let mut metrics = vec![
        Metric::text(
            t!("view.counter_ratios.metric.numerator"),
            raw(ratio.numerator.as_deref()).map(format::digits).unwrap_or_else(|| t!("view.counter_ratios.unknown")),
        )
        .keyed("view.counter_ratios.metric.numerator"),
        Metric::text(
            t!("view.counter_ratios.metric.base"),
            raw(ratio.base.as_deref()).map(format::digits).unwrap_or_else(|| t!("view.counter_ratios.unknown")),
        )
        .keyed("view.counter_ratios.metric.base"),
    ];
    if let Some(percent) = ratio.percent(sample) {
        metrics.push(
            Metric::text(
                t!("view.counter_ratios.metric.percent"),
                t!("view.counter_ratios.percent", value = format::digits(percent)),
            )
            .keyed("view.counter_ratios.metric.percent"),
        );
    }
    let descriptor = input(ratio.numerator.as_deref()).or_else(|| input(ratio.base.as_deref()));
    let rejected = gap(ratio.numerator.as_deref()).or_else(|| gap(ratio.base.as_deref()));
    let (native_object, native_instance) = if let Some(counter) = descriptor {
        (Some(counter.native_object.clone()), counter.native_instance.clone())
    } else if let Some(gap) = rejected {
        (Some(gap.native_object.clone()), gap.native_instance.clone())
    } else {
        (None, None)
    };
    let mut words = vec![match ratio.kind {
        CounterRatioKind::LocalSsdCacheHit => t!("view.counter_ratios.local_ssd.explanation"),
        CounterRatioKind::PlanCacheHit => t!("view.performance_counters.plan_cache_ratio.explanation"),
        CounterRatioKind::BufferCacheHit => t!("view.performance_counters.buffer_cache_ratio.explanation"),
        CounterRatioKind::LockWaitAverageInputs => t!("view.performance_counters.lock_wait_average.explanation"),
    }];
    words.extend(issues.iter().map(|issue| issue_words(*issue)));
    CounterRatioEntry {
        observation_key: key.to_owned(),
        kind: ratio.kind,
        scope: sample.scope,
        observed_at: ratio.observed_at.clone(),
        native_object,
        native_instance,
        issues,
        title: match ratio.kind {
            CounterRatioKind::LocalSsdCacheHit => t!("view.counter_ratios.local_ssd.title"),
            CounterRatioKind::PlanCacheHit => t!("view.performance_counters.plan_cache_ratio.title"),
            CounterRatioKind::BufferCacheHit => t!("view.performance_counters.buffer_cache_ratio.title"),
            CounterRatioKind::LockWaitAverageInputs => t!("view.performance_counters.lock_wait_average.title"),
        },
        explanation: words.join(" "),
        metrics,
    }
}

fn issue_words(issue: CounterRatioIssue) -> String {
    use CounterRatioIssue::*;
    match issue {
        UnknownProfile => t!("view.counter_ratios.issue.unknown_profile"),
        UnsupportedProfile => t!("view.counter_ratios.issue.unsupported_profile"),
        ReadClockUnavailable => t!("view.counter_ratios.issue.clock"),
        MissingNumerator => t!("view.counter_ratios.issue.missing_numerator"),
        MissingBase => t!("view.counter_ratios.issue.missing_base"),
        InvalidNumerator => t!("view.counter_ratios.issue.invalid_numerator"),
        InvalidBase => t!("view.counter_ratios.issue.invalid_base"),
        UnsupportedCounterType => t!("view.counter_ratios.issue.counter_type"),
        IncompatibleInputs => t!("view.counter_ratios.issue.inputs"),
        ZeroBase => t!("view.counter_ratios.issue.zero_base"),
        OutsideSubset => t!("view.counter_ratios.issue.outside_subset"),
        IntervalRequired => t!("view.counter_ratios.issue.interval_required"),
    }
}

#[cfg(test)]
mod tests;
