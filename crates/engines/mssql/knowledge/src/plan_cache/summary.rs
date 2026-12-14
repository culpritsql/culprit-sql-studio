//! Database-local plan cache gauges and the ad hoc subset used for advice.
use super::PlanCacheUse;
use crate::resources::sample::{ResourcePoint, ResourceSample};
use culprit_model::{
    MeasurementScope, Result, SourceState, StateSourceCoverage,
    error_detail::DeliveryProblem,
    native_counters::{CounterUnit, NativeCounterSample},
};
use std::collections::BTreeMap;

const CACHE: &str = "sys.dm_exec_cached_plans";

#[derive(Clone, Copy)]
struct Gauge {
    key: &'static str,
    column: &'static str,
    unit: CounterUnit,
}

impl Gauge {
    const fn new(key: &'static str, column: &'static str, unit: CounterUnit) -> Self {
        Self { key, column, unit }
    }

    fn sample(self, value: u64) -> NativeCounterSample {
        NativeCounterSample::gauge(self.key, value, self.unit, MeasurementScope::Database, CACHE, self.column)
    }

    fn value(self, sample: &NativeCounterSample) -> Option<u64> {
        if self.key != sample.key {
            return None;
        }
        let value = sample.value.integer()?;
        (*sample == self.sample(value)).then_some(value)
    }
}

const TOTAL_PLANS: Gauge = Gauge::new("plan-cache-total-entries", "total_plans", CounterUnit::Count);
const TOTAL_BYTES: Gauge = Gauge::new("plan-cache-total-bytes", "total_bytes", CounterUnit::Bytes);
const ADHOC_PLANS: Gauge =
    Gauge::new("plan-cache-adhoc-lookup-one-entries", "adhoc_lookup_one_entries", CounterUnit::Count);
const ADHOC_BYTES: Gauge =
    Gauge::new("plan-cache-adhoc-lookup-one-bytes", "adhoc_lookup_one_bytes", CounterUnit::Bytes);
const PREPARED_PLANS: Gauge =
    Gauge::new("plan-cache-prepared-lookup-one-entries", "prepared_lookup_one_entries", CounterUnit::Count);
const PREPARED_BYTES: Gauge =
    Gauge::new("plan-cache-prepared-lookup-one-bytes", "prepared_lookup_one_bytes", CounterUnit::Bytes);

const ADVICE: [Gauge; 4] = [TOTAL_PLANS, TOTAL_BYTES, ADHOC_PLANS, ADHOC_BYTES];
const PREPARED: [Gauge; 2] = [PREPARED_PLANS, PREPARED_BYTES];
pub const COUNTERS: usize = ADVICE.len() + PREPARED.len();

fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

/// Prepared lookups bound the acquired totals, but only the total and ad hoc
/// gauges establish advice. Keep their source positions alongside that decision.
pub struct RetainedPlanCache {
    pub application: PlanCacheUse,
    pub advice_positions: Vec<usize>,
}

pub struct PlanCacheSummary {
    pub total_plans: u64,
    pub total_bytes: u64,
    pub adhoc_lookup_one_entries: u64,
    pub adhoc_lookup_one_bytes: u64,
    pub prepared_lookup_one_entries: u64,
    pub prepared_lookup_one_bytes: u64,
}
impl PlanCacheSummary {
    pub fn application(&self) -> PlanCacheUse {
        PlanCacheUse {
            total_plans: self.total_plans as f64,
            total_bytes: self.total_bytes as f64,
            // Parameterized reuse does not increment usecounts. Prepared entries must never drive this advice.
            single_use_plans: self.adhoc_lookup_one_entries as f64,
            single_use_bytes: self.adhoc_lookup_one_bytes as f64,
        }
    }
    pub fn counters(&self) -> [NativeCounterSample; COUNTERS] {
        [
            TOTAL_PLANS.sample(self.total_plans),
            TOTAL_BYTES.sample(self.total_bytes),
            ADHOC_PLANS.sample(self.adhoc_lookup_one_entries),
            ADHOC_BYTES.sample(self.adhoc_lookup_one_bytes),
            PREPARED_PLANS.sample(self.prepared_lookup_one_entries),
            PREPARED_BYTES.sample(self.prepared_lookup_one_bytes),
        ]
    }

    pub(super) fn consistent(&self) -> bool {
        let bounded = |adhoc: u64, prepared, total| adhoc.checked_add(prepared).is_some_and(|sum| sum <= total);
        bounded(self.adhoc_lookup_one_entries, self.prepared_lookup_one_entries, self.total_plans)
            && bounded(self.adhoc_lookup_one_bytes, self.prepared_lookup_one_bytes, self.total_bytes)
    }

    pub fn recorded_counter(row: &impl ResourceSample) -> Option<&NativeCounterSample> {
        let ResourcePoint::Gauge(sample) = row.resource_point()? else { return None };
        let observed = row.sample_identity();
        (observed.source.as_str() == crate::read_sources::query_store::PLAN_CACHE_USE.id
            && observed.key == sample.key
            && observed.is_plain_at(sample.scope))
        .then_some(sample)
    }

    pub fn accepts_row(row: &impl ResourceSample) -> bool {
        Self::recorded_counter(row).and_then(Self::counter_value).is_some()
    }

    fn counter_value(sample: &NativeCounterSample) -> Option<u64> {
        ADVICE.iter().chain(&PREPARED).find_map(|gauge| gauge.value(sample))
    }

    /// The SQL aggregate is atomic, including the two prepared gauges. A retained read
    /// gap can withhold the result but cannot change the measured population.
    pub fn retained<'a>(
        coverage: &[StateSourceCoverage],
        samples: impl IntoIterator<Item = Option<(usize, &'a NativeCounterSample)>>,
        read_complete: bool,
    ) -> Result<Option<RetainedPlanCache>> {
        let [source] = coverage else { return Err(invalid()) };
        if !source.is_valid()
            || source.source != crate::read_sources::query_store::PLAN_CACHE_USE.id
            || (source.state == SourceState::Collected && source.records as usize != COUNTERS)
        {
            return Err(invalid());
        }
        let mut values = BTreeMap::new();
        for row in samples {
            let (position, sample) = row.ok_or_else(invalid)?;
            if position >= source.records as usize || values.values().any(|&(_, stored)| stored == position) {
                return Err(invalid());
            }
            let value = Self::counter_value(sample).ok_or_else(invalid)?;
            if values.insert(sample.key.as_str(), (value, position)).is_some() {
                return Err(invalid());
            }
        }
        if values.len() > source.records as usize || (read_complete && values.len() != source.records as usize) {
            return Err(invalid());
        }
        if !read_complete || source.state != SourceState::Collected {
            return Ok(None);
        }
        let read = |gauge: Gauge| values.get(gauge.key).map(|&(value, _)| value).ok_or_else(invalid);
        let summary = Self {
            total_plans: read(TOTAL_PLANS)?,
            total_bytes: read(TOTAL_BYTES)?,
            adhoc_lookup_one_entries: read(ADHOC_PLANS)?,
            adhoc_lookup_one_bytes: read(ADHOC_BYTES)?,
            prepared_lookup_one_entries: read(PREPARED_PLANS)?,
            prepared_lookup_one_bytes: read(PREPARED_BYTES)?,
        };
        if !summary.consistent() {
            return Err(invalid());
        }
        let advice_positions = ADVICE
            .iter()
            .map(|gauge| values.get(gauge.key).map(|&(_, position)| position).ok_or_else(invalid))
            .collect::<Result<_>>()?;
        Ok(Some(RetainedPlanCache { application: summary.application(), advice_positions }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::read_sources::query_store::PLAN_CACHE_USE;

    fn point() -> PlanCacheSummary {
        PlanCacheSummary {
            total_plans: 20,
            total_bytes: 300,
            adhoc_lookup_one_entries: 8,
            adhoc_lookup_one_bytes: 90,
            prepared_lookup_one_entries: 12,
            prepared_lookup_one_bytes: 210,
        }
    }

    #[test]
    fn replay_admits_only_the_declared_gauges_and_withholds_advice_for_an_unread_subset() {
        let source = [StateSourceCoverage::collected(PLAN_CACHE_USE.id.into(), COUNTERS as u32)];
        let replay = |samples: &[NativeCounterSample], complete| {
            PlanCacheSummary::retained(&source, samples.iter().enumerate().map(Some), complete)
        };
        let mut samples = point().counters();
        samples.reverse();
        let restored = replay(&samples, true).unwrap().unwrap();
        assert_eq!(restored.application, point().application());
        assert_eq!(restored.advice_positions, [5, 4, 3, 2]);
        let repeated = samples.iter().map(|sample| Some((0, sample)));
        assert!(PlanCacheSummary::retained(&source, repeated, true).is_err());
        let foreign = samples.iter().enumerate().map(|(index, sample)| Some((index + 1, sample)));
        assert!(PlanCacheSummary::retained(&source, foreign, true).is_err());
        assert!(replay(&samples[2..], false).unwrap().is_none());
        assert!(replay(&samples[2..], true).is_err());
        samples[2] = samples[1].clone();
        assert!(replay(&samples, true).is_err());

        let mut samples = point().counters();
        samples[0].scope = MeasurementScope::Server;
        assert_eq!(TOTAL_PLANS.value(&samples[0]), None);
        assert!(replay(&samples, true).is_err());
        let mut samples = point().counters();
        samples[3].native_name = PREPARED_BYTES.column.into();
        assert_eq!(ADHOC_BYTES.value(&samples[3]), None);
        assert!(replay(&samples, true).is_err());
    }

    #[test]
    fn combined_subsets_cannot_overflow_into_an_accepted_total() {
        let mut summary = point();
        assert!(summary.consistent());
        summary.total_plans = u64::MAX;
        summary.prepared_lookup_one_entries = u64::MAX;
        assert!(!summary.consistent());
        summary = point();
        summary.total_bytes = u64::MAX;
        summary.adhoc_lookup_one_bytes = u64::MAX;
        assert!(!summary.consistent());
    }
}
