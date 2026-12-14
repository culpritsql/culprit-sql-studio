//! MySQL and MariaDB operational report preparation.

use culprit_model::reports::memory_participants::MemoryParticipantsReport;

pub(super) use super::{Snapshot, admit_explanation, recorded_operational};

pub(crate) mod galera;
pub(crate) mod group_replication;

pub(super) fn explained_session_memory(snapshot: &mut Snapshot) -> Option<MemoryParticipantsReport> {
    let captured = crate::facts::mysql::session_memory(snapshot)?;
    let source = snapshot.sources.iter().find(|source| *source.source == *captured.source);
    let result = if captured.is_valid() {
        let rows: Vec<_> = captured.observations.iter().collect();
        culprit_mysql_knowledge::session_memory::explain(&rows, source)
    } else {
        Err(culprit_model::error::Error::invalid(culprit_model::t!("view.session_memory.invalid_capture")))
    };
    let source_id = captured.source.clone();
    if result.is_err() && snapshot.server.engine != culprit_portable_roster::engine_ids::MYSQL {
        return None;
    }
    admit_explanation(snapshot, source_id, culprit_model::message!("view.session_memory.invalid_capture"), result)
}

pub(super) mod operational_sections;
