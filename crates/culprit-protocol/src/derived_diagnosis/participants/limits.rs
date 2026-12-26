//! One case has a fixed size. What has to go is chosen where the case is judged.
use super::{DerivedParticipant, DerivedParticipants, DerivedStatement};
use crate::derived_diagnosis::MAX_DERIVED_SQL_BYTES;
use culprit_model::{plan::DefinitionPayload, serialization::json_size};

pub const MAX_PARTICIPANTS: usize = 32;
pub const MAX_WAIT_EDGES: usize = 64;
pub const MAX_SHARED_WAITS: usize = 16;
/// More of them no longer say where to look.
pub const MAX_NARROWED_STATEMENTS: usize = 16;
/// The looks at which most of them aren't listed.
pub const MAX_END_COUNTS: usize = 8;
/// Half of what one saved incident may have.
pub const MAX_PARTICIPANT_BYTES: usize = 128 * 1024;

/// Whether one text is short enough for a case. A longer one is whole only in the row that is linked beside it.
pub fn has_room_for_text(sql: &DefinitionPayload) -> bool {
    match sql {
        DefinitionPayload::Available { text, .. } => text.len() <= MAX_DERIVED_SQL_BYTES,
        DefinitionPayload::Unavailable { .. } => true,
    }
}

impl DerivedParticipants {
    pub(super) fn within_limits(&self) -> bool {
        let statements = self.entries.iter().flat_map(DerivedParticipant::known_statements);
        self.entries.len() <= MAX_PARTICIPANTS
            && self.edges.len() <= MAX_WAIT_EDGES
            && self.shared_waits.len() <= MAX_SHARED_WAITS
            && self.counted_ends.len() <= MAX_END_COUNTS
            && statements.flat_map(DerivedStatement::texts).all(has_room_for_text)
            && json_size(self, MAX_PARTICIPANT_BYTES).is_ok()
    }
}
