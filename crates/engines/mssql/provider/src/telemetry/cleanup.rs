//! Open the bounded cleanup transport and bind the selected native approval.
use crate::{
    SourceReadMetrics,
    activity::ActivityApproval,
    conn::Pool,
    read::{FrozenReader, NativeRead, ReadSession},
};
use culprit_model::Result;
use culprit_mssql_knowledge::{
    cleanup::capture::CleanupRead,
    operations::reads::cleanup::{Capture, MAX_READER_QUERIES, MAX_RECORDS},
};
use culprit_protocol::CollectionBudget;
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;

pub(super) const MAX_QUERIES: u32 = MAX_READER_QUERIES + ReadSession::SESSION_SETUP_QUERIES;
const MAX_PAGE_BYTES: u32 = 32 * 1024;

pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        max_snapshot_rows: requested.max_snapshot_rows.min(MAX_RECORDS),
        page_rows: requested.page_rows.min(MAX_RECORDS),
        page_bytes: requested.page_bytes.min(MAX_PAGE_BYTES),
        total_bytes: requested.total_bytes.min(MAX_PAGE_BYTES),
        max_pages: requested.max_pages.min(MAX_RECORDS),
        max_queries: requested.max_queries.min(MAX_QUERIES),
        statement_timeout_ms: requested.statement_timeout_ms.min(1_000),
        total_timeout_ms: requested.total_timeout_ms.min(15_000),
        ..requested.clone()
    }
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
