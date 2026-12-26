//! What an engine compares its own facts with. Core finds the earlier scan and says which one it was.

use crate::own_checks::{OwnChecks, OwnFacts};
use culprit_model::{BaselineReference, ScanReference};

/// The same fact, with what the earlier scan counted. It keeps no start that this earlier scan doesn't confirm.
pub type Comparison<Own> = fn(&Own, &OwnFacts<'_, Own>, &ScanReference) -> Own;

pub trait OwnHistory: OwnChecks {
    /// How this fact takes its start from an earlier scan. `None` is a fact that counts nothing.
    fn comparison(&self) -> Option<Comparison<Self>>;
    /// The earlier scans that the engine's own facts were compared with.
    fn baselines(facts: &OwnFacts<'_, Self>) -> Vec<BaselineReference>;
}
