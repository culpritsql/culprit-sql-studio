//! What a read brings back, and how many of its rows a capture keeps.
use std::collections::BTreeSet;

use culprit_model::{
    StateSourceCoverage,
    coverage::{FailureKindsPart, SourcePart, UnreadLog},
};

use super::{Availability, Read};
use crate::evidence::ClickHouseObservation;

pub struct CapturedRows {
    pub rows: Vec<ClickHouseObservation>,
    /// Why these aren't all rows that belong here.
    pub part: Option<SourcePart>,
    /// The server counted them itself, so the coverage can say how many aren't here.
    pub(super) kinds: Option<FailureKinds>,
    /// Set when the log had too much for the whole time. The rows are all that there are since then.
    pub unread_log: Option<UnreadLog>,
}

impl CapturedRows {
    pub fn new(rows: Vec<ClickHouseObservation>, part: Option<SourcePart>) -> Self {
        Self { rows, part, kinds: None, unread_log: None }
    }

    /// Keep the first rows, at most so many. The coverage says that there were more.
    pub(super) fn keep(&mut self, most: usize) {
        if self.rows.len() > most {
            self.part.get_or_insert(SourcePart::FirstRows { of: None });
            self.rows.truncate(most);
        }
        if let Some(left_out) = self.kinds.and_then(|kinds| kinds.left_out_of(&self.rows)) {
            self.part = Some(left_out);
        }
    }

    pub(super) fn coverage(&self, read: &Read) -> StateSourceCoverage {
        let observed = Availability::Observed { records: self.rows.len() as u32, part: self.part.clone() };
        observed.coverage(read).with_unread_log(self.unread_log.clone())
    }
}

/// So many kinds of failure are in the log, and so many of them are frequent enough for an incident.
#[derive(Clone, Copy)]
pub struct FailureKinds {
    pub(super) all: u64,
    pub(super) enough: u64,
}

impl FailureKinds {
    fn left_out_of(self, rows: &[ClickHouseObservation]) -> Option<SourcePart> {
        let shown = rows.iter().filter_map(|row| match row {
            ClickHouseObservation::Failure(failure) => Some((&failure.family, failure.exception_code)),
            _ => None,
        });
        let read = shown.collect::<BTreeSet<_>>().len() as u64;
        (read < self.all).then(|| {
            let enough_left_out = self.enough.saturating_sub(read);
            SourcePart::FailureKinds(FailureKindsPart { read, of: self.all, enough_left_out })
        })
    }
}

/// So many rows of each list stay if all lists together may have `most`. Only the longest ones lose some.
pub(super) fn rows_that_stay(lengths: &[usize], most: usize) -> Vec<usize> {
    let mut shortest_first: Vec<_> = (0..lengths.len()).collect();
    shortest_first.sort_by_key(|&list| lengths[list]);
    let (mut stay, mut left) = (vec![0; lengths.len()], most);
    for (done, list) in shortest_first.into_iter().enumerate() {
        stay[list] = lengths[list].min(left / (lengths.len() - done));
        left -= stay[list];
    }
    stay
}
