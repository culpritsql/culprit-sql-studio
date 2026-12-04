//! Portable workload values and the exact positions of their native snapshot companions.
pub use culprit_model::workload::{
    Cadence, CounterScope, CounterSet, PER_DAY_MIN_HOURS, PlanHistory, PlanHistoryKind, PlanVariant, QueryStat,
    QueryTrend, QueryVariantFamily, RATE_MIN_HOURS, ScanSpan, Spread, StatementActivity, StatementCost, Timeline,
    TimelineSource, Workload,
};

mod native;
pub use native::{PlanAttachment, QueryCostsNative, QueryNative, WorkloadNative, WorkloadPlanSlot};
