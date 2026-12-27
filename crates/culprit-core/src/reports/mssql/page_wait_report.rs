//! Page-target explanations reference observed waiters and metadata. They never assert transient latch ownership.

mod activity;
pub use activity::PageWaitActivityEvidence;
#[cfg(test)]
mod tests;
