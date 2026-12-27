//! What an alert tells. It asks what arrived in the warehouse and not what happened, so that an outage keeps nothing from
//! being told. Something counts from its own first arrival: another analysis of the same data is no news, and an incident
//! that only a later analysis could show is. The stores ask it with these numbers.
use super::query_helpers::names;
use culprit_model::{Result, Severity};

/// A finding that was so old when it arrived raises no alert, or else a new version of the rules would tell about weeks of
/// old reads. The answers about its hour have it. It is news again when nobody found it for so long. An incident is told
/// once, and has no such limit if it went on for a while. One that was over in a moment has it, such as a deadlock or a
/// failed job: if its first time was too old, it is told with the first one that isn't.
pub const NEWS_HOURS: u32 = 24;

/// An alert says when something happened and when it arrived, if more than this lies between them.
pub const BOTH_TIMES_AFTER_SECONDS: u32 = 10 * 60;

/// The mildest first. A finding whose severity rises is news.
const SEVERITIES: [Severity; 3] = [Severity::Low, Severity::Medium, Severity::High];

/// The names under which the stores' templates find these numbers.
pub fn numbers(quoted: impl Fn(&str) -> Result<String>) -> Result<[(&'static str, String); 2]> {
    Ok([("$NEWS_HOURS", NEWS_HOURS.to_string()), ("$SEVERITIES", names(SEVERITIES.iter(), quoted)?)])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_severity_has_its_place_among_the_others() {
        // A new severity doesn't compile here until it has a place.
        let place = |severity| match severity {
            Severity::Low => 0,
            Severity::Medium => 1,
            Severity::High => 2,
        };
        assert_eq!(SEVERITIES.map(place), [0, 1, 2]);
        assert!(SEVERITIES.is_sorted());
    }
}
