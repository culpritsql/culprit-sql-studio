//! Page-target explanations reference observed waiters and metadata. They never assert transient latch ownership.
// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_mssql::request_work::page_waits::report::{
    PageWaitExplanation, PageWaitRecordedIncident, PageWaitRecordedRequest, PageWaitReport, PageWaitTaskReference,
};

mod activity;
pub use activity::PageWaitActivityEvidence;
mod participation;
pub use participation::{
    MAX_PAGE_WAIT_BLOCKING_CONTEXTS, PageWaitActivityReference, PageWaitBlockingBasis, PageWaitBlockingContext,
    PageWaitBlockingIssue, PageWaitBlockingParticipation, page_wait_blocking_participation,
};
mod writers;
pub use writers::{PageWaitWriterExplanation, PageWaitWriterReport};
mod holders;
pub use holders::{PageTaskHolderBound, PageTaskHolderExplanation, PageTaskHolderReport};
