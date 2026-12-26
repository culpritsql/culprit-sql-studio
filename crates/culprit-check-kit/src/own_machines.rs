//! What the machines below a server had left. Only an engine that measures them answers.

use culprit_model::i18n::Message;

/// Every sentence says what was measured and when. None of them is a cause, and none has a limit.
pub trait OwnMachines: Sized {
    /// When each machine had the least left in these readings, the earliest reading first. A reading that found out nothing
    /// is named with its reason. Nothing if none of these facts is about machines.
    fn over_time(facts: &[&Self]) -> Vec<Message>;
}
