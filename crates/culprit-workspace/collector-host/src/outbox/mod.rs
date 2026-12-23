//! Capture identity, private transaction scopes and durable lifecycle.

/// Turns a journal's SQL error into ours. It's a macro because `locate_error!` records the line that it stands on:
/// each statement keeps its own, where a function would give them all the same one.
macro_rules! failed_here {
    ($($rule:literal)?) => {
        |cause: rusqlite::Error| {
            $crate::failure::journal_failure(culprit_model::locate_error!($crate::outbox::storage() $(, $rule)?), &cause)
        }
    };
}

#[cfg(test)]
mod fixture;
mod lifecycle;
pub mod records;
pub mod repository;
pub mod room;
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

/// What the journal knew about local groups when a history was read. Only that owner can certify local absence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OriginalHistoryWitness {
    pub(crate) complete: bool,
    /// Changes with every added group.
    pub(crate) generation: i64,
}
impl OriginalHistoryWitness {
    pub fn is_complete(&self) -> bool {
        self.complete
    }
    /// Whether a group that was absent then is still known to be absent. An added group could be this one, and a
    /// complete roster is the only proof when nobody asked the archive.
    pub fn still_proves_absence(&self, now: &Self) -> bool {
        self.generation == now.generation && (!self.complete || now.complete)
    }
}
