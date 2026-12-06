//! Connected tuning inventory and plan-cache footprint observed between two database clocks.
use crate::{dataset::MssqlDataset, plan_cache::summary::PlanCacheSummary, workload_advice::capture::TuningRow};
use culprit_model::{StateSourceCoverage, time::ObservationWindow};
use culprit_protocol::{CollectionTarget, SourcePartition};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum QueryPlanPoint {
    Tuning,
    CacheSummary,
}
impl QueryPlanPoint {
    pub const fn dataset(self) -> MssqlDataset {
        match self {
            Self::Tuning => MssqlDataset::Tuning,
            Self::CacheSummary => MssqlDataset::PlanCacheSummary,
        }
    }
    pub const fn name(self) -> &'static str {
        match self {
            Self::Tuning => "tuning-state",
            Self::CacheSummary => "plan-cache-state",
        }
    }
}

pub struct QueryPlanFrame {
    pub target: CollectionTarget,
    pub partition: SourcePartition,
    pub window: ObservationWindow,
    pub sources: Vec<StateSourceCoverage>,
    pub rows: QueryPlanRows,
}

pub enum QueryPlanRows {
    Tuning(Vec<TuningRow>),
    CacheSummary(Option<PlanCacheSummary>),
}
