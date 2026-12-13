//! Immutable revisions sort by controller, episode and exact revision number.
//! The caller supplies the authenticated body together with its original receipt.
use super::MAX_INCIDENT_HISTORY_REVISIONS;
use crate::MAX_DIAGNOSTIC_EPISODES;
use culprit_model::{Result, error_detail::DeliveryProblem};
use std::collections::BTreeMap;

pub struct Revision<'a, T> {
    pub controller: u32,
    pub episode: &'a str,
    pub number: &'a str,
    pub value: &'a T,
}

/// Authenticate the whole bounded population before deciding whether its unique
/// members fit the display limit. A late contradiction cannot be hidden by that limit.
pub fn ordered<'a, T: PartialEq + 'a>(
    selected: impl ExactSizeIterator<Item = Result<Revision<'a, T>>>,
) -> Result<impl Iterator<Item = (&'a T, bool)>> {
    if selected.len() > MAX_DIAGNOSTIC_EPISODES {
        return Err(DeliveryProblem::Capacity.error());
    }
    let mut revisions = BTreeMap::new();
    for row in selected {
        let Revision { controller, episode, number, value } = row?;
        let number =
            number.parse::<u64>().ok().filter(|n| *n != 0).ok_or_else(|| DeliveryProblem::Integrity.error())?;
        if let Some(previous) = revisions.insert((controller, episode, number), value)
            && previous != value
        {
            return Err(DeliveryProblem::Conflict.error());
        }
    }
    if revisions.len() > MAX_INCIDENT_HISTORY_REVISIONS {
        return Err(DeliveryProblem::Capacity.error());
    }
    let mut previous = None;
    Ok(revisions.into_iter().map(move |((controller, episode, number), value)| {
        let predecessor_selected = number == 1 || previous == Some((controller, episode, number - 1));
        previous = Some((controller, episode, number));
        (value, predecessor_selected)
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
            Ok(Revision { controller: *controller, episode, number, value })
        });
        let result: Vec<_> = ordered(rows).unwrap().map(|(value, selected)| (*value, selected)).collect();
        assert_eq!(
            result,
            [("a1", true), ("a2", true), ("b3", false), ("other", false), ("penultimate", false), ("last", true),]
        );
    }

    #[test]
    fn only_a_canonical_revision_number_can_establish_a_predecessor() {
        for number in ["0", "+1", "01", " 1", "", "18446744073709551616"] {
            let row = Revision { controller: 2, episode: "a", number, value: &() };
            let Err(error) = ordered([Ok(row)].into_iter()) else {
                panic!("noncanonical revision {number:?} was accepted")
            };
            assert_eq!(error.detail, DeliveryProblem::Integrity.error().detail);
        }
    }

    #[test]
    fn a_conflicting_receipt_is_not_an_idempotent_repeat() {
        let copies = [("body", "one"), ("body", "two")];
        let rows = copies.iter().map(|value| Ok(Revision { controller: 2, episode: "a", number: "1", value }));
        let Err(error) = ordered(rows) else { panic!("conflicting receipts were accepted") };
        assert_eq!(error.detail, DeliveryProblem::Conflict.error().detail);
    }
}
