//! Immutable revisions sort by controller, episode and exact revision number.
//! The caller supplies the authenticated body together with its original receipt.
use super::MAX_INCIDENT_HISTORY_REVISIONS;
use crate::{EpisodeRevision, MAX_DIAGNOSTIC_EPISODES};
use culprit_model::{Result, error_detail::DeliveryProblem};
use std::collections::{BTreeMap, BTreeSet};

pub struct Revision<'a, T> {
    pub controller: u32,
    pub episode: &'a str,
    pub number: EpisodeRevision,
    /// The one that a reader has before it.
    pub previous: Option<EpisodeRevision>,
    pub value: &'a T,
}

/// Authenticate the whole bounded population before deciding whether its unique
/// members fit the display limit. A late contradiction cannot be hidden by that limit.
/// Each member says whether the one that it names as its predecessor is there too. The numbers can have gaps.
pub fn ordered<'a, T: PartialEq + 'a>(
    selected: impl ExactSizeIterator<Item = Result<Revision<'a, T>>>,
) -> Result<impl Iterator<Item = (&'a T, bool)>> {
    if selected.len() > MAX_DIAGNOSTIC_EPISODES {
        return Err(DeliveryProblem::Capacity.error());
    }
    let mut revisions = BTreeMap::new();
    for row in selected {
        let Revision { controller, episode, number, previous, value } = row?;
        if let Some((_, before)) = revisions.insert((controller, episode, number), (previous, value))
            && before != value
        {
            return Err(DeliveryProblem::Conflict.error());
        }
    }
    if revisions.len() > MAX_INCIDENT_HISTORY_REVISIONS {
        return Err(DeliveryProblem::Capacity.error());
    }
    let selected: BTreeSet<_> = revisions.keys().copied().collect();
    Ok(revisions.into_iter().map(move |((controller, episode, _), (previous, value))| {
        (value, previous.is_none_or(|previous| selected.contains(&(controller, episode, previous))))
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_revision_order_never_inherits_a_predecessor_from_a_different_episode_or_controller() {
        let choices = [
            (1, "b", "3", "b3"),
            (1, "a", "2", "a2"),
            (2, "b", "4", "other"),
            (1, "a", "1", "a1"),
            (1, "b", "3", "b3"),
            (3, "c", "18446744073709551615", "last"),
            (3, "c", "18446744073709551614", "penultimate"),
        ];
        let rows = choices.iter().map(|(controller, episode, number, value)| {
            let number: EpisodeRevision = number.parse().unwrap();
            Ok(Revision { controller: *controller, episode, number, previous: number.previous(), value })
        });
        let result: Vec<_> = ordered(rows).unwrap().map(|(value, selected)| (*value, selected)).collect();
        assert_eq!(
            result,
            [("a1", true), ("a2", true), ("b3", false), ("other", false), ("penultimate", false), ("last", true),]
        );
    }

    #[test]
    fn a_revision_follows_the_one_that_it_names_whatever_steps_said_nothing_in_between() {
        let choices = [("1", None), ("2", Some("1")), ("3", Some("1")), ("7", Some("3")), ("9", Some("8"))];
        let rows = choices.iter().map(|choice| {
            let (number, previous) = (choice.0.parse().unwrap(), choice.1.map(|number| number.parse().unwrap()));
            Ok(Revision { controller: 1, episode: "a", number, previous, value: choice })
        });
        let result: Vec<_> = ordered(rows).unwrap().map(|(value, selected)| (value.0, selected)).collect();
        assert_eq!(result, [("1", true), ("2", true), ("3", true), ("7", true), ("9", false)]);
    }

    #[test]
    fn a_conflicting_receipt_is_not_an_idempotent_repeat() {
        let copies = [("body", "one"), ("body", "two")];
        let rows = copies.iter().map(|value| {
            Ok(Revision { controller: 2, episode: "a", number: EpisodeRevision::FIRST, previous: None, value })
        });
        let Err(error) = ordered(rows) else { panic!("conflicting receipts were accepted") };
        assert_eq!(error.detail, DeliveryProblem::Conflict.error().detail);
    }
}
