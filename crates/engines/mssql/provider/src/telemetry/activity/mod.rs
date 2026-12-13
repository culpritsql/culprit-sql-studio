//! The baseline persists native metadata before any optional SQL or owner investigation.
use crate::SourceReadMetrics;
#[cfg(test)]
use crate::activity::{IdentityDetail, ReadOptions};
use crate::conn::Pool;
use culprit_model::{ErrorCode, Result};
use culprit_mssql_knowledge::activity::MssqlActivityPoint;
use culprit_mssql_knowledge::activity::reads::held::telemetry::participants::Census;
use culprit_protocol::CollectionBudget;
use culprit_protocol::activity::ActivityFrame;
use std::sync::Arc;

pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    crate::read::ReadSession::budget_including_setup(
        requested,
        culprit_mssql_knowledge::activity::reads::held::telemetry::participants::census_budget(requested),
    )
}

pub type ActivityCensusCapture =
    Box<dyn culprit_read::NativeFrozenCapture<Frame = ActivityFrame<MssqlActivityPoint>, Work = SourceReadMetrics>>;

pub(crate) fn open(
    pool: Arc<Pool>,
    subject: &culprit_protocol::CollectionSubject,
    requested: &CollectionBudget,
    host: String,
    port: u16,
    approval: Option<crate::activity::ActivityApproval>,
) -> Result<ActivityCensusCapture> {
    let scope = crate::activity::census_scope::CensusScope::from_subject(subject)?;
    let budget = bounded_budget(requested);
    if approval.is_some() && budget != *requested {
        return Err(culprit_model::Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
    }
    let guard = approval.as_ref().map(|profile| profile.guard().clone());
    let reader = super::held::open(pool, requested, budget, host, port, guard)?.with_census_scope(scope);
    Ok(Box::new(super::held::Reader::new(reader, Census(approval.map(|profile| profile.binding())))))
}

#[cfg(test)]
type CensusReader<R> = super::held::Reader<R, Census>;
#[cfg(test)]
mod tests;
