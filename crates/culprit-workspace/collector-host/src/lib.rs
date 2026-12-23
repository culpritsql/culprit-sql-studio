//! Engine-independent persistence for capture, recovery and scheduling.
//! Native validation and diagnostic decisions are supplied by Workspace.
pub mod file_store;
pub mod fleet;
pub mod object_store;
pub mod outbox;
use culprit_admission::durable_fs;
use culprit_collector::{blocking_state, failure, journal_open, quarantine};
