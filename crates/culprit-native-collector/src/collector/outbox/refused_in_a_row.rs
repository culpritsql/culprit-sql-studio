//! The memory behind an incident that nobody can follow. The diagnosis decides what follows from it.
use std::collections::{BTreeMap, BTreeSet};

/// How many samples in a row couldn't change an open incident, by database. After a restart each one gets all its
/// samples again.
#[derive(Default)]
pub(crate) struct RefusedInARow(BTreeMap<String, BTreeMap<String, u32>>);

impl RefusedInARow {
    /// A sample of this database is diagnosed, and these are its open incidents now. The others don't count any more.
    /// Returns the refused ones with their new number.
    pub(crate) fn count<'a>(
        &mut self,
        database: String,
        open: &BTreeSet<&str>,
        went_on: &BTreeSet<&str>,
        refused: impl Iterator<Item = &'a String>,
    ) -> Vec<(String, u32)> {
        let mut known = self.0.remove(&database).unwrap_or_default();
        known.retain(|incident, _| open.contains(incident.as_str()) && !went_on.contains(incident.as_str()));
        let mut counted = Vec::new();
        for incident in refused.filter(|incident| open.contains(incident.as_str())) {
            let times = known.entry(incident.clone()).or_default();
            *times = times.saturating_add(1);
            counted.push((incident.clone(), *times));
        }
        if !known.is_empty() {
            self.0.insert(database, known);
        }
        counted
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn count(all: &mut RefusedInARow, open: &[&str], went_on: &[&str], refused: &[&str]) -> Vec<u32> {
        let refused = refused.iter().map(|incident| incident.to_string()).collect::<Vec<_>>();
        let (open, went_on) = (open.iter().copied().collect(), went_on.iter().copied().collect());
        all.count("orders".into(), &open, &went_on, refused.iter()).into_iter().map(|(_, times)| times).collect()
    }

    #[test]
    fn only_samples_that_say_something_about_an_incident_count() {
        let mut all = RefusedInARow::default();
        assert_eq!(count(&mut all, &["a", "b"], &["b"], &["a"]), [1]);
        assert_eq!(count(&mut all, &["a", "b"], &[], &[]), [0; 0], "this one has nothing to do with it");
        assert_eq!(count(&mut all, &["a", "b"], &[], &["a", "b"]), [2, 1]);
        assert_eq!(count(&mut all, &["a", "b"], &["a"], &["b"]), [2]);
        assert_eq!(count(&mut all, &["a", "b"], &[], &["a"]), [1], "it went on in between");
    }

    #[test]
    fn an_incident_that_is_over_or_never_opened_is_forgotten() {
        let mut all = RefusedInARow::default();
        assert_eq!(count(&mut all, &["a"], &[], &["a", "never-opened"]), [1]);
        assert_eq!(count(&mut all, &[], &[], &[]), [0; 0]);
        assert!(all.0.is_empty());
        assert_eq!(count(&mut all, &["a"], &[], &["a"]), [1]);
    }

    #[test]
    fn each_database_has_its_own() {
        let mut all = RefusedInARow::default();
        count(&mut all, &["a"], &[], &["a"]);
        assert!(all.count("billing".into(), &BTreeSet::new(), &BTreeSet::new(), [].iter()).is_empty());
        assert_eq!(count(&mut all, &["a"], &[], &["a"]), [2]);
    }
}
