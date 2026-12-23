//! Interactive retained plans keep their transport and application budget in the driver.
use crate::conn::Pool;
use culprit_model::Result;
use culprit_mssql_knowledge::plan_capture::RetainedActualPlan;
use culprit_protocol::RetainedActualPlanRequest;
use std::sync::Arc;
pub(crate) mod progress;
pub(crate) use culprit_mssql_knowledge::plan_cache::reads::actual::*;
pub(crate) use progress::query_progress;
#[cfg(test)]
mod layout;
#[cfg(test)]
mod native_tests;
#[cfg(test)]
pub(crate) mod retained;
#[cfg(test)]
use culprit_model::{ErrorCode, plan::PlanKind};
#[cfg(test)]
use culprit_mssql_knowledge::plan_capture as mssql;
#[cfg(test)]
use culprit_protocol::CollectionStop;
/// Read the retained actual plan independently of Query Store's runtime population or observation window.
pub(crate) async fn last_actual_plan(
    pool: &Arc<Pool>,
    host: &str,
    port: u16,
    request: &RetainedActualPlanRequest,
) -> Result<RetainedActualPlan> {
    retained::validate_request(request)?;
    let maximum = crate::read::ReadSession::application_budget().max_plan_bytes as usize;
    let host = host.to_owned();
    let request = request.clone();
    pool.observe(|reader| Box::pin(async move { read_retained_plan(reader, &host, port, &request, maximum).await }))
        .await
}

/// Why a running statement shows no per-operator progress.
#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::request_work::progress::reads::no_profiling;

#[cfg(test)]
mod tests;
