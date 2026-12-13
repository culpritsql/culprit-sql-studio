//! Database-local plan cache gauges and the ad hoc subset used for advice.
use super::PlanCacheUse;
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

/// Prepared lookups establish the bounds of the acquisition but are never single-use evidence.
pub fn supports_advice(sample: &NativeCounterSample) -> bool {
    ADVICE.iter().any(|gauge| gauge.value(sample).is_some())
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

    /// The SQL aggregate is atomic, including the two prepared gauges. A retained read
    /// gap can withhold the result but cannot change the measured population.
    pub fn retained<'a>(
        coverage: &[StateSourceCoverage],
        samples: impl IntoIterator<Item = Option<&'a NativeCounterSample>>,
        read_complete: bool,
    ) -> Result<Option<Self>> {
        let [source] = coverage else { return Err(invalid()) };
        if !source.is_valid()
            || source.source != crate::read_sources::query_store::PLAN_CACHE_USE.id
            || (source.state == SourceState::Collected && source.records as usize != COUNTERS)
        {
            return Err(invalid());
        }
        let mut values = BTreeMap::new();
        for row in samples {
            let sample = row.ok_or_else(invalid)?;
            let value = ADVICE.iter().chain(&PREPARED).find_map(|gauge| gauge.value(sample)).ok_or_else(invalid)?;
            if values.insert(sample.key.as_str(), value).is_some() {
                return Err(invalid());
            }
        }
        if values.len() > source.records as usize || (read_complete && values.len() != source.records as usize) {
            return Err(invalid());
        }
        if !read_complete || source.state != SourceState::Collected {
            return Ok(None);
        }
        let read = |gauge: Gauge| values.get(gauge.key).copied().ok_or_else(invalid);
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
        Ok(Some(summary))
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
            PlanCacheSummary::retained(&source, samples.iter().map(Some), complete)
        };
        let mut samples = point().counters();
        samples.reverse();
        assert_eq!(replay(&samples, true).unwrap().unwrap().application(), point().application());
        assert_eq!(samples.each_ref().map(supports_advice), [false, false, true, true, true, true]);
        assert!(replay(&samples[2..], false).unwrap().is_none());
        assert!(replay(&samples[2..], true).is_err());
        samples[2] = samples[1].clone();
        assert!(replay(&samples, true).is_err());

        let mut samples = point().counters();
        samples[0].scope = MeasurementScope::Server;
        assert!(!supports_advice(&samples[0]));
        assert!(replay(&samples, true).is_err());
        let mut samples = point().counters();
        samples[3].native_name = PREPARED_BYTES.column.into();
        assert!(!supports_advice(&samples[3]));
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
