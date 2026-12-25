//! One case has a fixed size. What has to go is chosen where the case is judged.
use super::DerivedParticipants;
use culprit_model::serialization::json_size;

pub const MAX_PARTICIPANTS: usize = 32;
pub const MAX_WAIT_EDGES: usize = 64;
pub const MAX_SHARED_WAITS: usize = 16;
/// More of them no longer say where to look.
pub const MAX_NARROWED_STATEMENTS: usize = 16;
/// Half of what one saved incident may have.
pub const MAX_PARTICIPANT_BYTES: usize = 128 * 1024;

impl DerivedParticipants {
    pub(super) fn within_limits(&self) -> bool {
        self.entries.len() <= MAX_PARTICIPANTS
            && self.edges.len() <= MAX_WAIT_EDGES
            && self.shared_waits.len() <= MAX_SHARED_WAITS
            && json_size(self, MAX_PARTICIPANT_BYTES).is_ok()
    }
}
