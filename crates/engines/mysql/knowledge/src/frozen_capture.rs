//! The selected native rows and coverage before the host binds a retained snapshot.

use crate::{native_failures::error_log::MysqlErrorLogSnapshot, session_memory::SessionMemorySnapshot};
use culprit_model::StateSourceCoverage;

pub enum FrozenCapture {
    ErrorLog { snapshot: MysqlErrorLogSnapshot, complete_scope: bool },
    SessionMemory { snapshot: SessionMemorySnapshot, coverage: StateSourceCoverage },
}
