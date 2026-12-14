//! Match replication observations to their immutable source counts. Native validity and read authority belong to the caller.
use crate::{MAX_REPLICATION_OBSERVATIONS, captured_snapshot::population::SourcePopulation};
use culprit_model::StateSourceCoverage;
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

pub fn admit<'a, Row: 'a>(
    sources: &'a [StateSourceCoverage],
    observations: impl IntoIterator<Item = &'a Row>,
    read_complete: bool,
    accepts_source: impl Fn(&StateSourceCoverage) -> bool,
    row_key: impl Fn(&'a Row) -> Option<(&'a str, String)>,
) -> Option<Membership<'a, Row>> {
    let mut population = SourcePopulation::new(sources).ok()?;
    let observations = observations.into_iter();
    if observations.size_hint().0 > MAX_REPLICATION_OBSERVATIONS || !sources.iter().all(accepts_source) {
        return None;
    }
    let mut rows = BTreeMap::new();
    for row in observations {
        let (name, key) = row_key(row)?;
        // The declared sources share the same upper budget. A stream without
        // a size hint must account for each row before we retain its key.
        population.claim(name).ok()?;
        if rows.insert((name, key), row).is_some() {
            return None;
        }
    }
    if read_complete && !population.accounts_for_all_rows() {
        return None;
    }
    Some(Membership { sources: population.into_source_counts(), rows, read_complete })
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
    fn a_borrowed_replication_stream_preserves_rows_and_enforces_the_limit_without_a_size_hint() {
        let sources = [StateSourceCoverage::collected("replicas".into(), 2)];
        let rows = [0usize, 1, 2];
        fn key(n: &usize) -> Option<(&str, String)> {
            Some(("replicas", n.to_string()))
        }
        let read = admit(&sources, rows.iter().filter(|&&n| n == 1), false, |_| true, key).unwrap();
        let (_, point) = read.into_rows().next().unwrap();
        assert!(std::ptr::eq(point, &rows[1]));
        assert!(admit(&sources, rows.iter().filter(|_| true), false, |_| true, key).is_none());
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
