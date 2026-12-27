//! When a source of a database is late. A source has a rhythm of its own: the running statements are read each minute, and
//! some catalogs only every few hours. So its own reads say how long the next one may take. The stores calculate it with
//! these numbers, from what was published.
use super::ranked_answers::OPEN_WITHOUT_NEWS_DAYS;
use culprit_protocol::{collector_fleet::MAX_SCHEDULE_SECONDS, derived_diagnosis, source_observation};

/// Reads within so many seconds count as one. A collector that starts reads everything at once, and one that is started
/// ten times in an hour doesn't show a rhythm.
pub const MOMENT_SECONDS: u32 = 10 * 60;

/// With fewer moments the usual distance between two reads isn't known yet.
pub const ENOUGH_MOMENTS: u32 = 4;

/// A read is late after so many of its usual distances.
pub const LATE_AFTER: u32 = 3;

/// No schedule lets more time pass between two reads. It's the limit as long as the usual distance isn't known.
pub const LONGEST_DISTANCE_SECONDS: u32 = MAX_SCHEDULE_SECONDS + MAX_SCHEDULE_SECONDS / 2;

/// Nobody expects a source any more that wasn't read for so long. An incident without news ends its wait at the same time.
pub const UNREAD_AFTER_DAYS: u32 = OPEN_WITHOUT_NEWS_DAYS;

/// Culprit writes these itself while it diagnoses. That they arrive doesn't show that a database is read.
pub const LOCAL_SOURCES: [&str; 2] =
    [derived_diagnosis::DERIVED_DIAGNOSIS_SOURCE, source_observation::DIAGNOSTICS_SOURCE];

/// The names under which the stores' templates find these numbers.
pub fn numbers() -> [(&'static str, String); 5] {
    [
        ("$MOMENT_SECONDS", MOMENT_SECONDS),
        ("$ENOUGH_MOMENTS", ENOUGH_MOMENTS),
        ("$LATE_AFTER", LATE_AFTER),
        ("$LONGEST_DISTANCE", LONGEST_DISTANCE_SECONDS),
        ("$UNREAD_AFTER_DAYS", UNREAD_AFTER_DAYS),
    ]
    .map(|(name, number)| (name, number.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn warehouse_templates_use_four_ten_minute_samples_and_allow_three_intervals_before_warning() {
        let policy = BTreeMap::from(numbers());
        assert_eq!(policy["$MOMENT_SECONDS"], "600");
        assert_eq!(policy["$ENOUGH_MOMENTS"], "4");
        assert_eq!(policy["$LATE_AFTER"], "3");
        assert_eq!(policy["$UNREAD_AFTER_DAYS"], "7");
    }
}
