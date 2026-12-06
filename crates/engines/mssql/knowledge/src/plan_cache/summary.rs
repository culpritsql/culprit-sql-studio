//! Database-local plan cache gauges and the ad hoc subset used for advice.
use super::PlanCacheUse;
use culprit_model::{
    MeasurementScope,
    native_counters::{CounterUnit, NativeCounterSample},
};

pub const COUNTERS: usize = 6;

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
            ("plan-cache-total-entries", "total_plans", self.total_plans, CounterUnit::Count),
            ("plan-cache-total-bytes", "total_bytes", self.total_bytes, CounterUnit::Bytes),
            (
                "plan-cache-adhoc-lookup-one-entries",
                "adhoc_lookup_one_entries",
                self.adhoc_lookup_one_entries,
                CounterUnit::Count,
            ),
            (
                "plan-cache-adhoc-lookup-one-bytes",
                "adhoc_lookup_one_bytes",
                self.adhoc_lookup_one_bytes,
                CounterUnit::Bytes,
            ),
            (
                "plan-cache-prepared-lookup-one-entries",
                "prepared_lookup_one_entries",
                self.prepared_lookup_one_entries,
                CounterUnit::Count,
            ),
            (
                "plan-cache-prepared-lookup-one-bytes",
                "prepared_lookup_one_bytes",
                self.prepared_lookup_one_bytes,
                CounterUnit::Bytes,
            ),
        ]
        .map(|(key, name, value, unit)| {
            NativeCounterSample::gauge(key, value, unit, MeasurementScope::Database, "sys.dm_exec_cached_plans", name)
        })
    }
}
