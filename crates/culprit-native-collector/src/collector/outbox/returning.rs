//! What only the archive has of this queue: the last diagnosis of a database, and samples that nobody has diagnosed.
//! Every database is read meanwhile. But a new sample of such a database waits, because its diagnosis has to go on where
//! the last one ended.

use std::collections::{BTreeMap, BTreeSet};
use tokio::sync::watch;

/// Behind every sample that has a place.
#[cfg(any(test, feature = "analytical-delivery"))]
const LAST: i64 = i64::MAX;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Owed {
    has_diagnosis: bool,
    /// The places of its samples in the queue.
    samples: BTreeSet<i64>,
}

/// By database, or by the resource that several of them share. Every handle of the queue has the same one.
#[derive(Clone, Default)]
pub(crate) struct Returning(watch::Sender<BTreeMap<String, Owed>>);

#[cfg(any(test, feature = "analytical-delivery"))]
impl Returning {
    pub fn owes_diagnosis(&self, target: &str) {
        self.0.send_modify(|owed| owed.entry(target.to_owned()).or_default().has_diagnosis = true);
    }

    pub fn owes_sample(&self, target: &str, place: Option<i64>) {
        self.0.send_modify(|owed| _ = owed.entry(target.to_owned()).or_default().samples.insert(place.unwrap_or(LAST)));
    }

    /// It is back, or nobody can bring it back any more.
    pub fn settled_diagnosis(&self, target: &str) {
        self.settled(target, |owed| owed.has_diagnosis = false);
    }

    pub fn settled_sample(&self, target: &str, place: Option<i64>) {
        self.settled(target, |owed| _ = owed.samples.remove(&place.unwrap_or(LAST)));
    }

    fn settled(&self, target: &str, settle: impl FnOnce(&mut Owed)) {
        self.0.send_modify(|all| {
            if let Some(owed) = all.get_mut(target) {
                settle(owed);
                if *owed == Owed::default() {
                    all.remove(target);
                }
            }
        });
    }

    pub fn is_missing_diagnosis(&self, target: &str) -> bool {
        self.0.borrow().get(target).is_some_and(|owed| owed.has_diagnosis)
    }

    /// How many databases wait for something.
    pub fn databases(&self) -> usize {
        self.0.borrow().len()
    }
}

impl Returning {
    /// Whose last diagnosis is missing. None of their samples can be diagnosed.
    pub fn undiagnosed(&self) -> Vec<String> {
        self.0.borrow().iter().filter(|(_, owed)| owed.has_diagnosis).map(|(target, _)| target.clone()).collect()
    }

    /// Of these databases, only the samples before this place can be diagnosed.
    pub fn first_places(&self) -> BTreeMap<String, i64> {
        self.0.borrow().iter().filter_map(|(target, owed)| Some((target.clone(), *owed.samples.first()?))).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_database_waits_for_its_diagnosis_and_a_new_sample_for_every_older_one() {
        let returning = Returning::default();
        returning.owes_diagnosis("orders");
        for (target, place) in [("orders", Some(7)), ("orders", Some(5)), ("stock", None)] {
            returning.owes_sample(target, place);
        }
        let places = |all: &[(&str, i64)]| all.iter().map(|(target, place)| (target.to_string(), *place)).collect();
        assert_eq!((returning.undiagnosed(), returning.databases()), (vec!["orders".to_owned()], 2));
        assert_eq!(returning.first_places(), places(&[("orders", 5), ("stock", LAST)]));

        returning.settled_diagnosis("orders");
        returning.settled_sample("orders", Some(5));
        assert_eq!((returning.undiagnosed(), returning.databases()), (vec![], 2));
        assert_eq!(returning.first_places(), places(&[("orders", 7), ("stock", LAST)]));
        for (target, place) in [("orders", Some(7)), ("stock", None), ("unknown", None)] {
            returning.settled_sample(target, place);
        }
        assert_eq!((returning.first_places(), returning.databases()), (places(&[]), 0));
    }
}
