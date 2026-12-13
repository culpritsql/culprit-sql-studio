//! Bind the SQL Server Agent inventory to the original connection and setup budget.
use crate::{
    conn::Pool,
    read::{FrozenReader, ReadSession},
};
use culprit_model::Result;
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) use culprit_mssql_knowledge::agent_jobs::reads::bounded_budget;
use culprit_mssql_knowledge::agent_jobs::{capture::AgentInventory, reads::inventory::Capture};
use culprit_protocol::{CollectionBudget, CollectionSubject};
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;

pub fn collection_budget(caller: &CollectionBudget) -> CollectionBudget {
    crate::capture_budgets::bind(culprit_mssql_knowledge::capture_recipes::limits::AGENT_JOBS, caller)
}

pub type AgentJobsCapture = Box<dyn NativeFrozenCapture<Frame = AgentInventory, Work = crate::SourceReadMetrics>>;
pub(crate) fn open(
    pool: Arc<Pool>,
    subject: &CollectionSubject,
    requested: &CollectionBudget,
    host: String,
    port: u16,
) -> Result<AgentJobsCapture> {
    let budget = collection_budget(requested);
    let capture = Capture::new(subject, budget.clone(), host, port)?;
    let io = ReadSession::collection(pool, budget)?;
    Ok(Box::new(FrozenReader::bind(io, capture)))
}
#[cfg(test)]
use culprit_model::SharedResourceKind;
#[cfg(test)]
use culprit_mssql_knowledge::agent_jobs::reads::{ReadSubject, capture};
#[cfg(test)]
use culprit_mssql_knowledge::scan::areas::jobs::collect_from;
#[cfg(test)]
use culprit_protocol::{CollectionStop, SourceShutdown};
#[cfg(test)]
mod tests;

#[cfg(any(test, feature = "native-test-support"))]
pub(crate) mod native_tests;
