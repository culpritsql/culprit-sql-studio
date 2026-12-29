//! What every incident that only one engine has must do. An engine's test hands over its list of kinds, so a new one is
//! tested by being in it.
use crate::{own_incidents::KnownIncident, own_signals::OwnSignal};
use culprit_protocol::recipes::{OwnTrigger, Trigger};
use serde::{Serialize, de::DeserializeOwned};

/// Reads what reports and open cases have, one line for each. Every kind has a line, and each line is written again as it
/// was.
pub fn saved_incidents<Incident>(kinds: &[OwnTrigger], lines: &str) -> Vec<Incident>
where
    Incident: KnownIncident + Serialize + DeserializeOwned,
{
    saved(kinds, lines, |one: &Incident| (one.is_valid(), one.trigger()))
}

/// The same for what a poll or a later read shows of a request.
pub fn saved_signals<Signal>(kinds: &[OwnTrigger], lines: &str) -> Vec<Signal>
where
    Signal: OwnSignal + Serialize + DeserializeOwned,
{
    saved(kinds, lines, |one: &Signal| (one.is_valid(), one.declared().trigger))
}

fn saved<One>(kinds: &[OwnTrigger], lines: &str, says: fn(&One) -> (bool, Trigger)) -> Vec<One>
where
    One: Serialize + DeserializeOwned,
{
    let read = |line: &str| {
        let saved: One = serde_json::from_str(line).unwrap_or_else(|error| panic!("{error} in {line}"));
        assert_eq!(serde_json::to_string(&saved).unwrap(), line);
        assert!(says(&saved).0, "{line}");
        saved
    };
    let all: Vec<_> = lines.lines().map(read).collect();
    for (kind, _) in kinds {
        assert!(all.iter().any(|one| says(one).1.name() == *kind), "no line shows what a saved {kind} looks like");
    }
    all
}
