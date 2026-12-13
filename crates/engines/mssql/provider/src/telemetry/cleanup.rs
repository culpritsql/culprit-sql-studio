//! Open the bounded cleanup transport and bind the selected native approval.
use crate::{
    SourceReadMetrics,
    activity::ActivityApproval,
    conn::Pool,
    read::{FrozenReader, NativeRead, ReadSession},
};
use culprit_model::Result;
use culprit_mssql_knowledge::{cleanup::capture::CleanupRead, operations::reads::cleanup::Capture};
use culprit_protocol::CollectionBudget;
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;

pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    crate::capture_budgets::bind(culprit_mssql_knowledge::capture_recipes::limits::CLEANUP, requested)
}

pub type CleanupCapture = Box<dyn NativeFrozenCapture<Frame = CleanupRead, Work = SourceReadMetrics>>;

pub(crate) fn open(
    pool: Arc<Pool>,
    budget: &CollectionBudget,
    host: String,
    port: u16,
    profile: Option<ActivityApproval>,
) -> Result<CleanupCapture> {
    let bounded = bounded_budget(budget);
    if profile.is_some() && bounded != *budget {
        return Err(culprit_model::Error::new(
            culprit_model::ErrorCode::Unsupported,
            culprit_model::t!("collection.unsupported"),
        ));
    }
    bounded.validate()?;
    let mut io = ReadSession::collection(pool, bounded.clone())?;
    if let Some(approval) = &profile {
        io = io.with_profile(approval.guard().clone());
    }
    Ok(from_reader(io, host, port, bounded.max_snapshot_rows, profile))
}

fn from_reader<R: NativeRead + 'static>(
    io: R,
    host: String,
    port: u16,
    max_rows: u32,
    profile: Option<ActivityApproval>,
) -> CleanupCapture {
    let capture = Capture::new(host, port, max_rows, profile.as_ref().map(ActivityApproval::binding));
    Box::new(FrozenReader::bind(io, capture))
}

#[cfg(feature = "native-test-support")]
pub(crate) mod control_fixture;
#[cfg(test)]
mod tests;
