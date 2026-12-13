//! Keep admission and the final binding on the original connection.
use crate::SourceReadMetrics;
use crate::conn::Pool;
use culprit_model::Result;
use culprit_mssql_knowledge::activity::blocking::{BlockingLookup, BlockingRead};
use culprit_mssql_knowledge::activity::reads::held::telemetry::participants::BlockingRequest;
use culprit_protocol::CollectionBudget;
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;

pub type BlockingCapture = Box<dyn NativeFrozenCapture<Frame = BlockingRead, Work = SourceReadMetrics>>;
pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    crate::read::ReadSession::budget_including_setup(
        requested,
        culprit_mssql_knowledge::activity::reads::held::telemetry::participants::blocking_budget(requested),
    )
}
pub(crate) fn open(
    pool: Arc<Pool>,
    lookup: BlockingLookup,
    requested: &CollectionBudget,
    host: String,
    port: u16,
    profile: Option<crate::activity::ActivityApproval>,
) -> Result<BlockingCapture> {
    let guard = profile.as_ref().map(|approval| approval.guard().clone());
    let request = BlockingRequest { lookup, profile: profile.map(|approval| approval.binding()) };
    let reader = super::held::open(pool, requested, bounded_budget(requested), host, port, guard)?;
    Ok(Box::new(super::held::Reader::new(reader, request)))
}
#[cfg(test)]
use crate::activity::{ActivityReader, IdentityDetail, ReadOptions};
#[cfg(test)]
use culprit_protocol::{NativeReadContext, SourceShutdown};
#[cfg(test)]
type BlockingReader<R> = super::held::Reader<R, BlockingRequest>;

#[cfg(test)]
mod tests;
