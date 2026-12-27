//! Which read of the machines below a server belongs to an incident.
use culprit_model::{i18n::MessageValue, message, parse_utc_instant};
use culprit_protocol::derived_diagnosis::DerivedMachines;
use std::cmp::Reverse;

/// Further away from the beginning of an incident, a read says nothing about it any more.
const NEAR_MINUTES: i64 = 5;

/// From when until when something was read.
pub type ReadAt<'a> = (&'a str, &'a str);

/// The read closest to the one that opened the incident. Of two that are just as close, the later one counts, because it saw
/// what the incident did. `None` if none is close enough.
pub fn nearest<'a, Read>(opened: ReadAt<'_>, reads: impl IntoIterator<Item = (Read, ReadAt<'a>)>) -> Option<Read> {
    let near = reads.into_iter().filter_map(|(read, at)| Some((distance(opened, at)?, Reverse(millis(at.1)?), read)));
    let near = near.filter(|(distance, ..)| *distance <= NEAR_MINUTES * 60_000);
    near.min_by_key(|(distance, ended, _)| (*distance, *ended)).map(|(.., read)| read)
}

/// Milliseconds between two reads, and none if they overlap.
fn distance(one: ReadAt<'_>, other: ReadAt<'_>) -> Option<i64> {
    let gap = |ended: &str, began: &str| Some((millis(began)? - millis(ended)?).max(0));
    Some(gap(one.1, other.0)?.max(gap(other.1, one.0)?))
}

fn millis(at: &str) -> Option<i64> {
    parse_utc_instant(at).ok().map(|at| at.timestamp_millis())
}

/// What an incident says if nobody asked the machines close enough to its beginning.
pub fn not_read() -> DerivedMachines {
    let minutes = NEAR_MINUTES as f64;
    let said = message!("view.case.machines_unread", n = minutes, minutes = MessageValue::Count(minutes));
    DerivedMachines { read: None, said: vec![said.into()] }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OPENED: ReadAt<'_> = ("2026-03-04T10:00:00Z", "2026-03-04T10:00:01Z");

    fn nearest_of(reads: &[(&'static str, &'static str)]) -> Option<usize> {
        nearest(OPENED, reads.iter().copied().enumerate())
    }

    #[test]
    fn the_read_closest_to_the_beginning_counts_whether_it_came_before_or_after() {
        let before = ("2026-03-04T09:57:00Z", "2026-03-04T09:57:02Z");
        let after = ("2026-03-04T10:01:00Z", "2026-03-04T10:01:02Z");
        assert_eq!(nearest_of(&[before, after]), Some(1));
        assert_eq!(nearest_of(&[before]), Some(0));
        assert_eq!(nearest_of(&[after, before, OPENED]), Some(2));
    }

    #[test]
    fn a_read_from_long_before_or_after_says_nothing() {
        let long_before = ("2026-03-04T09:54:00Z", "2026-03-04T09:54:59Z");
        let long_after = ("2026-03-04T10:05:02Z", "2026-03-04T10:05:03Z");
        assert_eq!(nearest_of(&[long_before, long_after, ("some day", "some day")]), None);
        assert_eq!(nearest_of(&[("2026-03-04T09:54:00Z", "2026-03-04T09:55:00Z")]), Some(0), "just five minutes");
    }

    #[test]
    fn of_two_that_are_just_as_close_the_later_one_counts() {
        let before = ("2026-03-04T09:59:00Z", "2026-03-04T09:59:50Z");
        let after = ("2026-03-04T10:00:11Z", "2026-03-04T10:00:12Z");
        assert_eq!(nearest_of(&[before, after]), Some(1));
        assert_eq!(nearest_of(&[after, before]), Some(0));
    }
}
