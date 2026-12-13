//! Bind a grant request and retain the original reader until coverage is confirmed.
use crate::SourceReadMetrics;
use crate::conn::Pool;
use culprit_model::Result;
use culprit_mssql_knowledge::activity::reads::held::telemetry::resources::GrantRequest;
use culprit_mssql_knowledge::request_work::memory::capture::{GrantLookup, GrantRead};
use culprit_protocol::CollectionBudget;
use culprit_read::{NativeFrozenCapture, NativeProfileGuard};
use std::sync::Arc;

pub type GrantCapture = Box<dyn NativeFrozenCapture<Frame = GrantRead, Work = SourceReadMetrics>>;
pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    crate::read::ReadSession::budget_including_setup(
        requested,
        culprit_mssql_knowledge::scan::areas::request_memory::bounded_budget(requested),
    )
}
pub(crate) fn open(
    pool: Arc<Pool>,
    lookup: Option<GrantLookup>,
    requested: &CollectionBudget,
    host: String,
    port: u16,
    profile: Option<NativeProfileGuard>,
) -> Result<GrantCapture> {
    let reader = super::held::open(pool, requested, bounded_budget(requested), host, port, profile)?;
    Ok(Box::new(super::held::Reader::new(reader, GrantRequest(lookup))))
}
#[cfg(test)]
use crate::activity::{ActivityReader, IdentityDetail, ReadOptions};
#[cfg(test)]
use crate::read::NativeRead;
#[cfg(test)]
use culprit_protocol::{CollectionStop, LocalResourceReadScope, SourceShutdown};
#[cfg(test)]
type GrantReader<R> = super::held::Reader<R, GrantRequest>;
#[cfg(test)]
fn read_options(requested: &CollectionBudget) -> ReadOptions {
    ReadOptions { budget: bounded_budget(requested), identity: IdentityDetail::Endpoint }
}

#[cfg(test)]
fn from_reader<R: NativeRead>(reader: ActivityReader<R>, lookup: Option<GrantLookup>) -> GrantReader<R> {
    GrantReader::new(reader, GrantRequest(lookup))
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod focused_tests;

#[cfg(test)]
mod profile_tests;

#[cfg(test)]
mod output_tests;
