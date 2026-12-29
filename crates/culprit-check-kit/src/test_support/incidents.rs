//! What every incident that only one engine has must do. An engine's test hands over its list of kinds, so a new one is
//! tested by being in it.
use crate::own_incidents::KnownIncident;
use culprit_protocol::recipes::OwnTrigger;
use serde::{Serialize, de::DeserializeOwned};

/// Reads what reports and open cases have, one line for each. Every kind has a line, and each line is written again as it
/// was.
pub fn saved_incidents<Incident>(kinds: &[OwnTrigger], lines: &str) -> Vec<Incident>
where
    Incident: KnownIncident + Serialize + DeserializeOwned,
{
    let read = |line: &str| {
        let saved: Incident = serde_json::from_str(line).unwrap_or_else(|error| panic!("{error} in {line}"));
        assert_eq!(serde_json::to_string(&saved).unwrap(), line);
        assert!(saved.is_valid(), "{line}");
        saved
    };
    let all: Vec<_> = lines.lines().map(read).collect();
    for (kind, _) in kinds {
        assert!(all.iter().any(|one| one.trigger().name() == *kind), "no line shows what a saved {kind} looks like");
    }
    all
}
