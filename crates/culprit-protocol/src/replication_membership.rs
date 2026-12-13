//! Match replication observations to their immutable source counts. Native validity and read authority belong to the caller.
use crate::{MAX_REPLICATION_OBSERVATIONS, capture::MAX_SNAPSHOT_SOURCES};
use culprit_model::{SourceState, StateSourceCoverage};
use std::collections::BTreeMap;

/// A complete admission pass preserves the declared order of sources and the
/// unique native keys used to compare rows, including in an incomplete read.
pub struct Membership<'a, Row> {
    sources: Vec<(&'a StateSourceCoverage, usize)>,
    rows: BTreeMap<(&'a str, String), &'a Row>,
    read_complete: bool,
}

impl<'a, Row> Membership<'a, Row> {
    pub fn complete(&self) -> bool {
        self.read_complete
    }

    pub fn sources(&self) -> impl ExactSizeIterator<Item = (&'a StateSourceCoverage, usize)> + '_ {
        self.sources.iter().copied()
    }

    pub fn into_rows(self) -> impl ExactSizeIterator<Item = ((&'a str, String), &'a Row)> {
        self.rows.into_iter()
    }
}

pub fn admit<'a, Row>(
    sources: &'a [StateSourceCoverage],
    observations: &'a [Row],
    read_complete: bool,
    accepts_source: impl Fn(&StateSourceCoverage) -> bool,
    row_key: impl Fn(&'a Row) -> Option<(&'a str, String)>,
) -> Option<Membership<'a, Row>> {
    if sources.is_empty() || sources.len() > MAX_SNAPSHOT_SOURCES || observations.len() > MAX_REPLICATION_OBSERVATIONS {
        return None;
    }
    let mut by_name = BTreeMap::new();
    let mut membership = Vec::with_capacity(sources.len());
    let mut declared = 0u64;
    for source in sources {
        if !source.is_valid()
            || !accepts_source(source)
            || by_name.insert(source.source.as_str(), membership.len()).is_some()
        {
            return None;
        }
        membership.push((source, 0usize));
        declared += u64::from(source.records);
    }
    if declared > MAX_REPLICATION_OBSERVATIONS as u64 {
        return None;
    }
    let mut rows = BTreeMap::new();
    for row in observations {
        let (name, key) = row_key(row)?;
        let (source, count) = &mut membership[*by_name.get(name)?];
        if !matches!(source.state, SourceState::Collected | SourceState::Partial)
            || rows.insert((name, key), row).is_some()
        {
            return None;
        }
        *count += 1;
    }
    membership
        .iter()
        .all(|(source, count)| {
            *count <= source.records as usize && (!read_complete || *count == source.records as usize)
        })
        .then_some(Membership { sources: membership, rows, read_complete })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn admits(sources: &[StateSourceCoverage], rows: &[(&str, &str)], complete: bool) -> bool {
        admit(sources, rows, complete, |_| true, |&(source, key)| Some((source, key.into()))).is_some()
    }

    #[test]
    fn membership_preserves_source_order_and_counts_but_orders_rows_by_source_and_key() {
        let sources = [
            StateSourceCoverage::collected("replicas".into(), 3),
            StateSourceCoverage::observed("links".into(), 1, false),
            StateSourceCoverage::collected("empty".into(), 0),
        ];
        let rows = [("replicas", "b"), ("links", "a"), ("replicas", "a")];
        let read = admit(&sources, &rows, false, |_| true, |&(source, key)| Some((source, key.into()))).unwrap();
        assert!(!read.complete());
        assert_eq!(
            read.sources().map(|(s, n)| (s.source.as_str(), s.records, n)).collect::<Vec<_>>(),
            [("replicas", 3, 2), ("links", 1, 1), ("empty", 0, 0)],
        );
        let ordered = read.into_rows().collect::<Vec<_>>();
        assert_eq!(
            ordered,
            [
                (("links", "a".into()), &rows[1]),
                (("replicas", "a".into()), &rows[2]),
                (("replicas", "b".into()), &rows[0]),
            ]
        );
    }

    #[test]
    fn retained_rows_respect_original_counts_and_per_source_keys() {
        let sources = [
            StateSourceCoverage::collected("replicas".into(), 2),
            StateSourceCoverage::observed("links".into(), 1, false),
        ];
        let rows = [("replicas", "a"), ("replicas", "b"), ("links", "a")];
        assert!(admits(&sources, &rows, true));
        assert!(admits(&sources, &rows[..2], false));
        assert!(!admits(&sources, &rows[..2], true));
        assert!(!admits(&sources, &[rows[0], rows[0]], false));
        assert!(!admits(&sources, &[("unread", "a")], false));
        assert!(!admits(&sources, &[rows[2], ("links", "b")], false));
    }

    #[test]
    fn source_membership_requires_valid_unique_declarations_and_readable_rows() {
        let empty = StateSourceCoverage::collected("replicas".into(), 0);
        let unavailable =
            StateSourceCoverage::unavailable("links".into(), culprit_model::ErrorCode::PermissionDenied, None);
        assert!(admits(&[empty.clone(), unavailable.clone()], &[], true));
        assert!(!admits(&[empty.clone(), empty.clone()], &[], false));
        assert!(!admits(&[empty], &[("replicas", "a")], false));
        assert!(!admits(&[unavailable], &[("links", "a")], false));
    }
}
