//! Statement evidence acquired from SQL Server Query Store or the plan cache.
use crate::query_store::compilation::CompileHistory;
use culprit_model::workload;
use culprit_mssql_portable::plan::MssqlPlan;
use culprit_mssql_portable::reports::page_reads::PageServerReadSummary;
use serde::{Deserialize, Serialize};

pub type Workload = workload::Workload<MssqlPlan, QueryCosts, PlanVariant>;
pub type QueryStat = workload::QueryStat<MssqlPlan, QueryCosts, PlanVariant>;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct QueryCosts {
    #[serde(flatten)]
    pub measurements: workload::QueryCosts,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compile_history: Option<CompileHistory>,
}

impl QueryCosts {
    pub fn is_empty(&self) -> bool {
        self.compile_history.is_none() && self.measurements.is_empty()
    }
}

pub type PlanVariant = workload::PlanVariant<PageServerReadSummary>;
