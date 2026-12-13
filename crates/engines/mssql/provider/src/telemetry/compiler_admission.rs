//! Bind the selected compiler request to the original connection.
use crate::SourceReadMetrics;
use crate::conn::Pool;
use culprit_model::Result;
use culprit_mssql_knowledge::request_work::compiler::{CompilerLookup, CompilerRead};
use culprit_protocol::CollectionBudget;
use culprit_read::{NativeFrozenCapture, NativeProfileGuard};
use std::sync::Arc;

pub type CompilerCapture = Box<dyn NativeFrozenCapture<Frame = CompilerRead, Work = SourceReadMetrics>>;
pub fn focused_budget(requested: &CollectionBudget) -> CollectionBudget {
    crate::read::ReadSession::budget_including_setup(
        requested,
        culprit_mssql_knowledge::activity::reads::held::telemetry::resources::compiler_budget(requested),
    )
}
pub(crate) fn open(
    pool: Arc<Pool>,
    lookup: CompilerLookup,
    requested: &CollectionBudget,
    host: String,
    port: u16,
    profile: Option<NativeProfileGuard>,
) -> Result<CompilerCapture> {
    let reader = super::held::open(pool, requested, focused_budget(requested), host, port, profile)?;
    Ok(Box::new(super::held::Reader::new(reader, lookup)))
}
#[cfg(test)]
use crate::activity::IdentityDetail;
#[cfg(test)]
use culprit_protocol::SourceShutdown;
#[cfg(test)]
type CompilerReader<R> = super::held::Reader<R, CompilerLookup>;

#[cfg(test)]
mod tests;
