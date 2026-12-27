//! What the machines below a server had left. Only an engine that measures them answers.

use culprit_model::{Result, i18n::Message};
use culprit_protocol::{
    own_rows::RowSource,
    saved_scan::{SavedCapture, SavedRow},
};

/// So many machines are described beside an incident. The engine says how many others there were.
pub const MOST_MACHINES: usize = 3;

/// Every sentence says what was measured and when. None of them is a cause, and none has a limit.
pub trait OwnMachines: Sized {
    /// Where the numbers come from, as a capture names it. A capture with this source asked for the machines.
    const SOURCE: &'static str;

    /// When each machine had the least left in these readings, the earliest reading first. A reading that found out nothing
    /// is named with its reason. Nothing if none of these facts is about machines.
    fn over_time(facts: &[&Self]) -> Vec<Message>;

    /// What the machines had left in this one read. `None` if it didn't ask for them.
    fn had_left<Source: RowSource<Row>, Row: SavedRow>(
        capture: &SavedCapture<'_, Self, Source, Row>,
    ) -> Result<Option<HadLeft>>;
}

/// What one read says about the machines.
#[derive(Debug, Default)]
pub struct HadLeft {
    /// The one with the least left comes first, and there are at most [`MOST_MACHINES`].
    pub machines: Vec<Machine>,
    /// How many others there were.
    pub others: Option<Message>,
    /// What isn't known, and why.
    pub missing: Vec<Message>,
}

#[derive(Debug)]
pub struct Machine {
    /// Its row in the capture.
    pub position: usize,
    /// What the link to that row is called.
    pub label: Message,
    pub said: Message,
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_machine_summary_has_room_for_the_three_most_constrained_hosts() {
        assert_eq!(super::MOST_MACHINES, 3);
    }
}
