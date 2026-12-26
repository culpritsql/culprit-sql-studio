//! Portable workload values and the exact positions of their native snapshot companions.

mod native;
pub use native::{PlanAttachment, QueryNative, WorkloadNative, WorkloadPlanSlot};

use crate::{WaitStat, signals::QueryCosts};
use culprit_portable_roster::BuiltinPlan as Plan;

pub type Workload = culprit_model::workload::Workload<Plan, QueryCosts, PlanVariant, WaitStat>;
pub type QueryStat = culprit_model::workload::QueryStat<Plan, QueryCosts, PlanVariant, WaitStat>;
pub type PlanHistory = culprit_model::workload::PlanHistory<Plan>;

/// What an engine whose data is on another machine counts for a plan.
pub(crate) type RemoteReads = culprit_mssql_portable::reports::page_reads::PageServerReadSummary;
pub type PlanVariant = culprit_model::workload::PlanVariant<RemoteReads>;
