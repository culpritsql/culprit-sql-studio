//! Capture identity, private transaction scopes and durable lifecycle.
#[cfg(test)]
mod fixture;
mod lifecycle;
pub mod records;
pub mod repository;
use culprit_model::{Error, Result, error_detail::OutboxProblem, locate_error};
use culprit_protocol::{OutboxLimits, QuarantineCounts, RecoveredQuarantine};
pub use lifecycle::{RevisionAuthority, StoreLifecycle};

// A request is retained verbatim both in the journal and in its bounded capture manifest.
pub const MAX_REQUEST_BYTES: usize = culprit_collector::collection_files::MAX_MANIFEST_BYTES;
pub const CAPTURE_ALLOWANCE: u64 = 256 * 1024;
pub const CAPTURE_ACCOUNTING: u64 = 4096;

/// Bounded startup details and current rule totals for the whole Outbox.
#[derive(Default)]
pub struct OutboxQuarantines {
    pub entries: Vec<RecoveredQuarantine>,
    pub quarantine_rules: QuarantineCounts,
    pub omitted: u32,
}

pub fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
pub fn validate_limits(limits: &OutboxLimits) -> Result<()> {
    if !limits.is_valid() {
        return Err(locate_error!(problem(OutboxProblem::InvalidLimits)));
    }
    Ok(())
}
pub fn problem(kind: OutboxProblem) -> Error {
    locate_error!(kind.error())
}
pub fn storage() -> Error {
    problem(OutboxProblem::Storage)
}

/// A single journal-owned roster generation; only that owner can certify local absence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OriginalHistoryWitness {
    pub(crate) complete: bool,
    pub(crate) generation: i64,
}
impl OriginalHistoryWitness {
    pub fn is_complete(&self) -> bool {
        self.complete
    }
}
