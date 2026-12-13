//! Page-target explanations reference observed waiters and metadata. They never assert transient latch ownership.

mod activity;
pub use activity::PageWaitActivityEvidence;
mod participation;
pub use participation::page_wait_blocking_participation;
mod writers;
pub use writers::{PageWaitWriterExplanation, PageWaitWriterReport};
