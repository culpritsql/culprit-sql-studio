//! MySQL and MariaDB operational report preparation.

pub(super) use super::{Snapshot, admit_explanation, recorded_operational};

pub(crate) mod galera;
pub(crate) mod group_replication;

pub(super) fn explained_session_memory(snapshot: &mut Snapshot) -> Option<culprit_core::MemoryParticipantsReport> {
    let captured = culprit_core::facts::mysql::session_memory(snapshot)?;
    let source = snapshot.sources.iter().find(|source| source.source == captured.source);
    let result = if captured.is_valid() {
        let rows: Vec<_> = captured.observations.iter().collect();
        crate::session_memory::explain(&rows, source)
    } else {
        Err(culprit_core::Error::invalid(culprit_core::t!("view.session_memory.invalid_capture")))
    };
    let source_id = captured.source.clone();
    if result.is_err() && snapshot.server.engine != culprit_core::engine_ids::MYSQL {
        return None;
    }
    admit_explanation(snapshot, source_id, culprit_core::message!("view.session_memory.invalid_capture"), result)
}
