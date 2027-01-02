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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        blocking::earlier_texts::tests::read,
        derived_diagnosis::participants::tests::{case, head},
    };
    use culprit_model::{NativeIdentity, wait_resources::WaitResourceKind};

    fn wait(longest: Option<u64>) -> SeenWait {
        SeenWait {
            at: UtcInstant::parse("2027-01-10T08:00:00Z").unwrap(),
            capture: read("poll", &['a']).capture,
            waiting: 2,
            longest: longest.map(Counter::new),
            taken: case([head("61")]),
        }
    }

    /// The incident shows the first one as its worst moment.
    #[test]
    fn a_kept_wait_has_somebody_who_waited_and_the_longest_one_comes_first() {
        let valid = |change: fn(&mut SeenWaits)| {
            let native = NativeIdentity::new("2:1:128");
            let mut seen = SeenWaits {
                waited_for: Some(ObservedWaitResource { kind: WaitResourceKind::MemoryPage, native }),
                hour: UtcInstant::parse("2027-01-10T08:00:00Z").unwrap(),
                kept: vec![wait(Some(90)), wait(Some(90)), wait(None)],
                others: 1,
                longest_other: Some(Counter::new(40)),
            };
            change(&mut seen);
            seen.is_valid()
        };
        assert!(valid(|_| {}) && valid(|seen| seen.waited_for = None));
        assert!(!valid(|seen| seen.waited_for.as_mut().unwrap().native = NativeIdentity::new("")));
        assert!(!valid(|seen| seen.kept.clear()));
        assert!(!valid(|seen| seen.kept.push(wait(None))), "more than fit");
        assert!(!valid(|seen| seen.kept.swap(1, 2)), "the longest one isn't first");
        assert!(!valid(|seen| seen.others = 0), "the longest of no others");
        assert!(valid(|seen| (seen.others, seen.longest_other) = (0, None)));
        assert!(!valid(|seen| seen.kept[1].waiting = 0));
        assert!(!valid(|seen| seen.kept[1].capture.source_scope_id.clear()));
        assert!(!valid(|seen| seen.kept[1].taken = DerivedParticipants::default()), "nobody took part");
        assert!(!valid(|seen| seen.kept[1].taken.entries.push(head("61"))), "one session twice");
    }
}
