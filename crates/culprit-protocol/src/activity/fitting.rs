//! Which rows of a list can be used. One that can't be true costs itself and never the whole list.

use super::ActivityFrameEntry;
use crate::CollectionStop;
use culprit_model::{
    NativeActivityIdentity, Result,
    coverage::{UnfitRow, UnfitRows},
};
use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
};

/// The rows that fit, and what was left out.
pub struct FittingRows<T> {
    pub rows: Vec<T>,
    pub unfit: Vec<UnfitRows>,
    /// The sessions of rows that contradict themselves. They're there, and nobody knows what they do. Somebody who waits for
    /// one of them waits for a session without a row.
    pub unknown_sessions: BTreeSet<NativeActivityIdentity>,
}

/// Leaves out each row that contradicts itself, the second row of one key, and every session whose number has gone to a later
/// one. If rows came and none is left, the answer can't be used.
///
/// `by_age` compares the generations of two sessions, because each engine writes them in its own way.
pub fn fitting_rows<T, Row: ActivityFrameEntry>(
    rows: Vec<T>,
    entry: impl Fn(&T) -> &Row,
    by_age: impl Fn(&str, &str) -> Ordering,
) -> Result<FittingRows<T>> {
    let mut latest = BTreeMap::<String, String>::new();
    for row in rows.iter().map(&entry).filter(|row| row.entry_is_valid()) {
        let session = &row.activity_key().session;
        let known = latest.entry(session.id.clone()).or_insert_with(|| session.generation.clone());
        if by_age(&session.generation, known).is_gt() {
            known.clone_from(&session.generation);
        }
    }
    let came = !rows.is_empty();
    let (mut unfit, mut unknown_sessions, mut keys) = (Vec::new(), BTreeSet::new(), BTreeSet::new());
    let mut rows = rows;
    rows.retain(|row| {
        let row = entry(row);
        let key = row.activity_key();
        let why = if !row.entry_is_valid() {
            unknown_sessions.insert(key.session.clone());
            UnfitRow::Impossible
        } else if latest.get(&key.session.id) != Some(&key.session.generation) {
            UnfitRow::EndedSession
        } else if !keys.insert(key.clone()) {
            UnfitRow::ListedTwice
        } else {
            return true;
        };
        UnfitRows::record(&mut unfit, why);
        false
    });
    if came && rows.is_empty() {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    }
    Ok(FittingRows { rows, unfit, unknown_sessions })
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::ActivityKey;

    struct Row {
        key: ActivityKey,
        is_possible: bool,
    }

    impl ActivityFrameEntry for Row {
        fn activity_key(&self) -> &ActivityKey {
            &self.key
        }
        fn entry_is_valid(&self) -> bool {
            self.is_possible
        }
        fn is_kind(&self, _: crate::activity::SessionKind) -> bool {
            false
        }
    }

    fn row(id: &str, generation: &str) -> Row {
        let session = NativeActivityIdentity { id: id.into(), generation: generation.into() };
        Row { key: ActivityKey { session, request: None, transaction: None }, is_possible: true }
    }

    fn fitting(rows: Vec<Row>) -> Result<FittingRows<Row>> {
        fitting_rows(rows, |row| row, str::cmp)
    }

    #[test]
    fn a_row_that_cannot_be_true_costs_only_itself() {
        let impossible = Row { is_possible: false, ..row("7", "monday") };
        let of_two = |rows| {
            let fitting = fitting(rows).unwrap();
            let left = fitting.rows.iter().map(|row| row.key.session.generation.clone()).collect::<Vec<_>>();
            (left, fitting.unfit, fitting.unknown_sessions.into_iter().map(|session| session.id).collect::<Vec<_>>())
        };
        let one = |why| vec![UnfitRows { why, rows: 1 }];
        assert_eq!(
            of_two(vec![impossible, row("8", "monday")]),
            (vec!["monday".into()], one(UnfitRow::Impossible), vec!["7".into()])
        );
        assert_eq!(
            of_two(vec![row("8", "monday"), row("8", "monday")]),
            (vec!["monday".into()], one(UnfitRow::ListedTwice), vec![])
        );
        // The one that logged in later has the number now, wherever it stands in the list.
        for rows in [vec![row("8", "monday"), row("8", "tuesday")], vec![row("8", "tuesday"), row("8", "monday")]] {
            assert_eq!(of_two(rows), (vec!["tuesday".into()], one(UnfitRow::EndedSession), vec![]));
        }
    }

    #[test]
    fn an_answer_without_a_row_that_fits_is_refused_and_an_empty_one_is_not() {
        let refused = fitting(vec![Row { is_possible: false, ..row("7", "monday") }]).err().unwrap();
        assert_eq!(CollectionStop::from_error(&refused), CollectionStop::InvalidPage);
        let nobody = fitting(Vec::new()).unwrap();
        assert!(nobody.rows.is_empty() && nobody.unfit.is_empty());
    }
}
