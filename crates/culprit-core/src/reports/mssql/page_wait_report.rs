//! Page-target explanations reference observed waiters and metadata. They never assert transient latch ownership.

mod activity;
pub use activity::PageWaitActivityEvidence;
mod participation;
pub use participation::{MAX_PAGE_WAIT_BLOCKING_CONTEXTS, page_wait_blocking_participation};
mod writers;
pub use writers::{PageWaitWriterExplanation, PageWaitWriterReport};
mod holders;
pub use holders::{PageTaskHolderBound, PageTaskHolderExplanation, PageTaskHolderReport};
