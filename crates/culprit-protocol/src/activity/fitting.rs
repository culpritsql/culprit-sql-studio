//! Which rows of a list can be used. One that can't be true costs itself and never the whole list.

use super::ActivityFrameEntry;
use crate::CollectionStop;
use culprit_model::{
    ActivityKey, NativeActivityIdentity, Result,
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
/// A row without an entry says only that somebody is there. It stays.
///
/// `by_age` compares the generations of two sessions, because each engine writes them in its own way.
pub fn fitting_rows<T, Row: ActivityFrameEntry>(
    rows: Vec<T>,
    entry: impl Fn(&T) -> Option<&Row>,
    by_age: impl Fn(&str, &str) -> Ordering,
) -> Result<FittingRows<T>> {
    let latest = latest_sessions(rows.iter().filter_map(&entry), by_age);
    let came = !rows.is_empty();
    let (mut unfit, mut unknown_sessions, mut keys) = (Vec::new(), BTreeSet::new(), BTreeSet::new());
    let mut rows = rows;
    rows.retain(|row| {
        let Some(row) = entry(row) else { return true };
        let key = row.activity_key();
        let why = if !row.entry_is_valid() {
            unknown_sessions.insert(key.session.clone());
            UnfitRow::Impossible
        } else if has_ended(&latest, key) {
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

/// The same for a list of tasks or grants. A row names what it is about, or nothing if it contradicts itself, and the request
/// behind it if somebody knows it.
///
/// Two rows of one task say different things about one moment, and nobody knows which one is true. So neither of them counts.
pub fn fitting_parts<T, Row: ActivityFrameEntry, Part: Ord>(
    mut rows: Vec<T>,
    part: impl Fn(&T) -> Option<Part>,
    request: impl Fn(&T) -> Option<&Row>,
    by_age: impl Fn(&str, &str) -> Ordering,
    unfit: &mut Vec<UnfitRows>,
) -> Result<Vec<T>> {
    let latest = latest_sessions(rows.iter().filter_map(&request), by_age);
    let mut listed = BTreeMap::<Part, usize>::new();
    for part in rows.iter().filter_map(&part) {
        *listed.entry(part).or_default() += 1;
    }
    let came = !rows.is_empty();
    rows.retain(|row| {
        let (part, request) = (part(row), request(row));
        let why = match part {
            Some(part) if request.is_none_or(ActivityFrameEntry::entry_is_valid) => {
                if request.is_some_and(|request| has_ended(&latest, request.activity_key())) {
                    UnfitRow::EndedSession
                } else if listed.get(&part) != Some(&1) {
                    UnfitRow::ListedTwice
                } else {
                    return true;
                }
            }
            _ => UnfitRow::Impossible,
        };
        UnfitRows::record(unfit, why);
        false
    });
    if came && rows.is_empty() {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    }
    Ok(rows)
}

/// The last look at a list, after its other questions were answered too: only the rows that still contradict nothing stay.
pub fn possible_rows<T>(
    mut rows: Vec<T>,
    is_possible: impl Fn(&T) -> bool,
    unfit: &mut Vec<UnfitRows>,
) -> Result<Vec<T>> {
    let came = !rows.is_empty();
    rows.retain(|row| {
        let is_possible = is_possible(row);
        if !is_possible {
            UnfitRows::record(unfit, UnfitRow::Impossible);
        }
        is_possible
    });
    if came && rows.is_empty() {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    }
    Ok(rows)
}

/// Who has each session number now.
fn latest_sessions<'a, Row: ActivityFrameEntry + 'a>(
    rows: impl Iterator<Item = &'a Row>,
    by_age: impl Fn(&str, &str) -> Ordering,
) -> BTreeMap<String, String> {
    let mut latest = BTreeMap::<String, String>::new();
    for row in rows.filter(|row| row.entry_is_valid()) {
        let session = &row.activity_key().session;
        let known = latest.entry(session.id.clone()).or_insert_with(|| session.generation.clone());
        if by_age(&session.generation, known).is_gt() {
            known.clone_from(&session.generation);
        }
    }
    latest
}

fn has_ended(latest: &BTreeMap<String, String>, key: &ActivityKey) -> bool {
    latest.get(&key.session.id) != Some(&key.session.generation)
}

#[cfg(test)]
mod tests {
    use super::*;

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
        fitting_rows(rows, |row| Some(row), str::cmp)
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
    fn two_rows_of_one_task_cost_both_and_the_other_tasks_stay() {
        let of_tasks = |tasks: Vec<(Option<u32>, Option<Row>)>| {
            let mut unfit = Vec::new();
            let tasks = fitting_parts(tasks, |task| task.0, |task| task.1.as_ref(), str::cmp, &mut unfit);
            (tasks.map(|tasks| tasks.into_iter().filter_map(|task| task.0).collect::<Vec<_>>()), unfit)
        };
        let working = |task, generation| (Some(task), Some(row("8", generation)));
        let one = |why, rows| vec![UnfitRows { why, rows }];
        let (left, unfit) = of_tasks(vec![working(1, "monday"), (Some(2), None), working(1, "monday")]);
        assert_eq!((left.unwrap(), unfit), (vec![2], one(UnfitRow::ListedTwice, 2)));
        // The tasks of a session that ended go with it, and nobody knows whose the one without a request is.
        let (left, unfit) = of_tasks(vec![working(1, "monday"), working(2, "tuesday"), (Some(3), None)]);
        assert_eq!((left.unwrap(), unfit), (vec![2, 3], one(UnfitRow::EndedSession, 1)));
        let (left, unfit) = of_tasks(vec![(None, None), (Some(3), None)]);
        assert_eq!((left.unwrap(), unfit), (vec![3], one(UnfitRow::Impossible, 1)));
        let refused = of_tasks(vec![working(1, "monday"), working(1, "monday")]).0.unwrap_err();
        assert_eq!(CollectionStop::from_error(&refused), CollectionStop::InvalidPage);
        assert!(of_tasks(Vec::new()).0.unwrap().is_empty());
    }

    #[test]
    fn a_row_that_turns_out_to_be_impossible_costs_only_itself() {
        let of = |rows: Vec<u32>| {
            let mut unfit = Vec::new();
            (possible_rows(rows, |row| *row < 9, &mut unfit).ok(), unfit)
        };
        let one = |rows| vec![UnfitRows { why: UnfitRow::Impossible, rows }];
        assert_eq!(of(vec![1, 9, 2, 10]), (Some(vec![1, 2]), one(2)));
        assert_eq!(of(vec![9]), (None, one(1)));
        assert_eq!(of(Vec::new()), (Some(Vec::new()), Vec::new()));
    }

    #[test]
    fn an_answer_without_a_row_that_fits_is_refused_and_an_empty_one_is_not() {
        let refused = fitting(vec![Row { is_possible: false, ..row("7", "monday") }]).err().unwrap();
        assert_eq!(CollectionStop::from_error(&refused), CollectionStop::InvalidPage);
        let nobody = fitting(Vec::new()).unwrap();
        assert!(nobody.rows.is_empty() && nobody.unfit.is_empty());
    }
}
