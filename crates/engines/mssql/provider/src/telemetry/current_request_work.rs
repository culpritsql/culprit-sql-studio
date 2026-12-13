//! Bind the selected statement to one profile and one held connection.
use crate::SourceReadMetrics;
use crate::conn::Pool;
use culprit_model::Result;
use culprit_mssql_knowledge::request_work::original::NativeCurrentWorkRead;
use culprit_protocol::CollectionBudget;
use culprit_protocol::request_work::NativeRequestOrigin;
use culprit_read::{NativeFrozenCapture, NativeProfileGuard};
use std::sync::Arc;

pub type CurrentWorkCapture = Box<dyn NativeFrozenCapture<Frame = NativeCurrentWorkRead, Work = SourceReadMetrics>>;
pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    crate::read::ReadSession::budget_including_setup(
        requested,
        culprit_mssql_knowledge::activity::reads::held::telemetry::statements::request_budget(requested),
    )
}
pub(crate) fn open(
    pool: Arc<Pool>,
    origin: NativeRequestOrigin,
    budget: &CollectionBudget,
    host: String,
    port: u16,
    profile: Option<NativeProfileGuard>,
) -> Result<CurrentWorkCapture> {
    let reader = super::held::open(pool, budget, bounded_budget(budget), host, port, profile)?;
    Ok(Box::new(super::held::Reader::new(reader, origin)))
}
#[cfg(test)]
use crate::activity::{ActivityReader, IdentityDetail, ReadOptions};
#[cfg(test)]
use crate::read::ReadSession;
#[cfg(test)]
use culprit_protocol::SourceShutdown;
#[cfg(test)]
type Reader<R> = super::held::Reader<R, NativeRequestOrigin>;

#[cfg(test)]
pub(super) mod tests;
