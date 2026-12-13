//! Portable workload values and the exact positions of their native snapshot companions.

mod native;
pub use native::{PlanAttachment, QueryCostsNative, QueryNative, WorkloadNative, WorkloadPlanSlot};

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{StatementTemporaryWork, WaitStat, signals::QueryCosts};
use culprit_portable_roster::BuiltinPlan as Plan;

pub type Workload = culprit_model::workload::Workload<Plan, QueryCosts, PlanVariant, WaitStat, StatementTemporaryWork>;
pub type QueryStat =
    culprit_model::workload::QueryStat<Plan, QueryCosts, PlanVariant, WaitStat, StatementTemporaryWork>;
pub type PlanHistory = culprit_model::workload::PlanHistory<Plan>;

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct PlanVariant {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub native_identity: Option<culprit_model::identity::NativePlanIdentity>,
    pub id: String,
    pub executions: f64,
    pub total_time_ms: f64,
    pub mean_time_ms: f64,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
    /// Native forcing state when the source established it; an absent observation is not false.
    pub is_forced: Option<bool>,
    pub min_time_ms: Option<f64>,
    pub max_time_ms: Option<f64>,
    pub stddev_time_ms: Option<f64>,
    /// The parameter values this plan was compiled for, as the engine reports them (SQL Server showplan).
    pub compiled: Option<String>,
    /// CPU time and logical reads across its runs, where the source keeps them per plan (Query Store): whether a
    /// slower plan does more work, or only waited longer while it ran.
    pub cpu_time_ms: Option<f64>,
    pub logical_reads: Option<f64>,
    /// Remote-page statistics for this native plan and execution population, independent from local/physical
    /// reads and runtime timing. Multiple fragments retain only explicitly derived statistics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub page_server_reads: Option<Box<culprit_mssql::query_store::page_server_reads::PageServerReadSummary>>,
}

impl culprit_model::workload::VariantIdentity for PlanVariant {
    fn id(&self) -> &str {
        &self.id
    }
}
