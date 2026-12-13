//! Preserve the selected readable-secondary profile and its session.
use crate::SourceReadMetrics;
use crate::conn::Pool;
use culprit_model::Result;
use culprit_mssql_knowledge::activity::reads::held::telemetry::recovery::RecoveryRequest;
use culprit_mssql_knowledge::replication::recovery::RecoveryRead;
use culprit_protocol::request_work::NativeRequestOrigin;
use culprit_protocol::{CollectionBudget, LocalResourceReadScope};
use culprit_read::{NativeFrozenCapture, NativeProfileGuard};
use std::sync::Arc;

pub type RecoveryCapture = Box<dyn NativeFrozenCapture<Frame = RecoveryRead, Work = SourceReadMetrics>>;
pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    crate::read::ReadSession::budget_including_setup(
        requested,
        culprit_mssql_knowledge::activity::reads::held::telemetry::recovery::bounded_budget(requested),
    )
}
pub(crate) fn open(
    pool: Arc<Pool>,
    selection: (NativeRequestOrigin, LocalResourceReadScope),
    requested: &CollectionBudget,
    host: String,
    port: u16,
    profile: Option<NativeProfileGuard>,
) -> Result<RecoveryCapture> {
    let budget = bounded_budget(requested);
    budget.validate()?;
    let request = RecoveryRequest {
        selection,
        profile: profile
            .as_ref()
            .map(|guard| Arc::new(guard.clone()) as Arc<dyn culprit_protocol::text_query::ReadBinding>),
    };
    let reader = super::held::open(pool, requested, budget, host, port, profile)?;
    Ok(Box::new(super::held::Reader::new(reader, request)))
}
#[cfg(test)]
use crate::activity::{ActivityReader, IdentityDetail, ReadOptions};
#[cfg(test)]
use crate::read::NativeRead;
#[cfg(test)]
use culprit_protocol::{MAX_BLOCKING_PARTICIPANTS, SourceShutdown};
#[cfg(test)]
type Reader<R> = super::held::Reader<R, RecoveryRequest>;

#[cfg(test)]
mod tests;
