//! Observe a native statement without owning its connection or deciding its admission.

use std::sync::Arc;

use culprit_model::ResolvedEngine;
use culprit_protocol::SourceShutdown;

pub type StatementSettlement = Box<dyn FnOnce(SourceShutdown) + Send>;

pub trait StatementObserver: Send + Sync {
    /// Called after the last pre-dispatch cancellation and approval check. Dropping the settlement
    /// callback leaves this statement unfinished.
    fn statement_started(&self, owner: ResolvedEngine) -> StatementSettlement;
}

/// Liveness of a previously admitted read. The caller still owns grant and request validation.
pub type ReadApproval = Arc<dyn Fn() -> bool + Send + Sync>;

/// Provisional progress published by the original native reader.
#[derive(Default)]
pub struct ReadProgress {
    pub rows: std::sync::atomic::AtomicU64,
    pub bytes: std::sync::atomic::AtomicU64,
    pub drained: std::sync::atomic::AtomicBool,
}
