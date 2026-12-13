//! Bind the selected task scope without widening the caller budget.
use crate::SourceReadMetrics;
use crate::conn::Pool;
use culprit_model::Result;
use culprit_mssql_knowledge::activity::reads::held::telemetry::resources::TaskSpaceRequest;
use culprit_mssql_knowledge::request_work::task_space::TaskSpaceRead;
use culprit_protocol::{CollectionBudget, LocalResourceReadScope};
use culprit_read::{NativeFrozenCapture, NativeProfileGuard};
use std::sync::Arc;

pub type TaskSpaceCapture = Box<dyn NativeFrozenCapture<Frame = TaskSpaceRead, Work = SourceReadMetrics>>;
pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    crate::read::ReadSession::budget_including_setup(
        requested,
        culprit_mssql_knowledge::scan::areas::task_space::bounded_budget(requested),
    )
}
pub(crate) fn open(
    pool: Arc<Pool>,
    scope: Option<LocalResourceReadScope>,
    budget: &CollectionBudget,
    host: String,
    port: u16,
    profile: Option<NativeProfileGuard>,
) -> Result<TaskSpaceCapture> {
    let reader = super::held::open(pool, budget, bounded_budget(budget), host, port, profile)?;
    Ok(Box::new(super::held::Reader::new(reader, TaskSpaceRequest(scope))))
}
#[cfg(test)]
use crate::activity::{ActivityReader, IdentityDetail, ReadOptions};
#[cfg(test)]
use crate::local_source::Context;
#[cfg(test)]
use crate::read::{NativeRead, ReadSession};
#[cfg(test)]
use culprit_protocol::SourceShutdown;
#[cfg(test)]
type TaskSpaceReader<R> = super::held::Reader<R, TaskSpaceRequest>;

#[cfg(test)]
mod tests;
