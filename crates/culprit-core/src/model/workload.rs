//! Portable workload values and the exact positions of their native snapshot companions.

mod native;
pub use native::{PlanAttachment, QueryCostsNative, QueryNative, WorkloadNative, WorkloadPlanSlot};

use crate::{StatementTemporaryWork, WaitStat, signals::QueryCosts};
use culprit_portable_roster::BuiltinPlan as Plan;

pub type Workload = culprit_model::workload::Workload<Plan, QueryCosts, PlanVariant, WaitStat, StatementTemporaryWork>;
pub type QueryStat =
    culprit_model::workload::QueryStat<Plan, QueryCosts, PlanVariant, WaitStat, StatementTemporaryWork>;
pub type PlanHistory = culprit_model::workload::PlanHistory<Plan>;

pub type PlanVariant =
    culprit_model::workload::PlanVariant<culprit_mssql::query_store::page_server_reads::PageServerReadSummary>;
