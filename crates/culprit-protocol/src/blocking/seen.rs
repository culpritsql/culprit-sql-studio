//! The waits that polls saw in one hour and that opened no incident. A statement can spend most of its time in them, and
//! then they are all that shows who made it wait.
use crate::{DiagnosticCaptureRef, derived_diagnosis::participants::DerivedParticipants};
use culprit_model::{Counter, UtcInstant, wait_resources::ObservedWaitResource};
use serde::{Deserialize, Serialize};

/// So many of the waits for one thing are kept with everybody who took part.
pub const MAX_SEEN_WAITS: usize = 3;

/// What the polls of one hour saw of the waits for one thing.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SeenWaits {
    /// `None` for those of which the server doesn't say what they waited for.
    pub waited_for: Option<ObservedWaitResource>,
    /// When the hour started.
    pub hour: UtcInstant,
    /// The one that had lasted longest comes first.
    pub kept: Vec<SeenWait>,
    /// So many more polls saw one.
    pub others: u32,
    /// The longest of the others. `None` if the server measured none of them.
    pub longest_other: Option<Counter>,
}

/// What one poll saw of it.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SeenWait {
    pub at: UtcInstant,
    pub capture: DiagnosticCaptureRef,
    /// How many requests waited at once.
    pub waiting: u32,
    /// How long the first of them had waited by then. `None` if the server doesn't measure it.
    pub longest: Option<Counter>,
    pub taken: DerivedParticipants,
}

/// A wait that a poll saw and that opened no incident.
#[derive(Clone, Debug, PartialEq)]
pub struct ShortWait {
    pub waited_for: Option<ObservedWaitResource>,
    pub wait: SeenWait,
}

impl SeenWaits {
    pub fn is_valid(&self) -> bool {
        let fits = |wait: &SeenWait| {
            wait.waiting > 0 && wait.capture.is_valid() && !wait.taken.is_empty() && wait.taken.is_valid()
        };
        self.waited_for.as_ref().is_none_or(ObservedWaitResource::is_valid)
            && (1..=MAX_SEEN_WAITS).contains(&self.kept.len())
            && self.kept.iter().all(fits)
            && self.kept.is_sorted_by(|one, next| one.longest >= next.longest)
            && (self.others > 0 || self.longest_other.is_none())
    }
}
