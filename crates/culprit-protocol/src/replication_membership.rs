//! Match replication observations to their immutable source counts. Native validity and read authority belong to the caller.
use crate::{MAX_REPLICATION_OBSERVATIONS, capture::MAX_SNAPSHOT_SOURCES};
use culprit_model::{SourceState, StateSourceCoverage};
use std::collections::{BTreeMap, BTreeSet};

pub fn valid_read<'a, Row>(
    sources: &[StateSourceCoverage],
    observations: &'a [Row],
    read_complete: bool,
    accepts_source: impl Fn(&StateSourceCoverage) -> bool,
    row_key: impl Fn(&'a Row) -> Option<(&'a str, String)>,
) -> bool {
    if sources.is_empty() || sources.len() > MAX_SNAPSHOT_SOURCES || observations.len() > MAX_REPLICATION_OBSERVATIONS {
        return false;
    }
    let mut membership = BTreeMap::new();
    let mut declared = 0u64;
    for source in sources {
        if !source.is_valid()
            || !accepts_source(source)
            || membership.insert(source.source.as_str(), (source, 0usize)).is_some()
        {
            return false;
        }
        declared += u64::from(source.records);
    }
    if declared > MAX_REPLICATION_OBSERVATIONS as u64 {
        return false;
    }
    let mut keys = BTreeSet::new();
    for row in observations {
        let Some((name, key)) = row_key(row) else {
            return false;
        };
        let Some((source, count)) = membership.get_mut(name) else {
            return false;
        };
        if !matches!(source.state, SourceState::Collected | SourceState::Partial) || !keys.insert((name, key)) {
            return false;
        }
        *count += 1;
    }
    membership.values().all(|(source, count)| {
        *count <= source.records as usize && (!read_complete || *count == source.records as usize)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn admits(sources: &[StateSourceCoverage], rows: &[(&str, &str)], complete: bool) -> bool {
        valid_read(sources, rows, complete, |_| true, |&(source, key)| Some((source, key.into())))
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
