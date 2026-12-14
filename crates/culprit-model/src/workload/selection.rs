//! A query ID alone can select a row only when it is nonblank and unique
//! across the original population. Keep IDs exact, including case and spacing.
use std::collections::HashMap;

/// An absent ID may still be read from a live source. An invalid selector
/// (blank or ambiguous) cannot authorize a lookup on any source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueryMatch<T> {
    Missing,
    Unique(T),
    Invalid,
}

impl<T> QueryMatch<T> {
    fn for_id(id: &str) -> Self {
        if id.trim().is_empty() { Self::Invalid } else { Self::Missing }
    }

    fn observe(&mut self, value: T) {
        *self = if matches!(self, Self::Missing) { Self::Unique(value) } else { Self::Invalid };
    }

    pub fn unique(self) -> Option<T> {
        match self {
            Self::Unique(value) => Some(value),
            Self::Missing | Self::Invalid => None,
        }
    }
}

/// Single selection, including preflight over a borrowed report before admitting its plan bodies.
pub fn select_query<'a, Row>(rows: &'a [Row], id: &str, key: impl Fn(&Row) -> &str) -> QueryMatch<&'a Row> {
    let mut result = QueryMatch::for_id(id);
    for row in rows {
        if matches!(result, QueryMatch::Invalid) {
            break;
        }
        if key(row) == id {
            result.observe(row);
        }
    }
    result
}

/// Index the complete population once when following many ID-only links.
/// An unplanned peer still makes the ID ambiguous.
pub struct QueryPositions<'a> {
    positions: HashMap<&'a str, QueryMatch<usize>>,
}

impl<'a> QueryPositions<'a> {
    pub fn new(ids: impl IntoIterator<Item = &'a str>) -> Self {
        let ids = ids.into_iter();
        let mut positions = HashMap::with_capacity(ids.size_hint().0);
        for (position, id) in ids.enumerate() {
            positions.entry(id).or_insert_with(|| QueryMatch::for_id(id)).observe(position);
        }
        Self { positions }
    }

    /// Every row can participate in comparisons keyed solely by query ID.
    pub fn is_complete(&self) -> bool {
        self.positions.values().all(|entry| matches!(entry, QueryMatch::Unique(_)))
    }

    /// Keep a missing workload entry distinct from a contradictory one for callers
    /// that can use absence as evidence.
    pub fn selection(&self, id: &str) -> QueryMatch<usize> {
        self.positions.get(id).copied().unwrap_or_else(|| QueryMatch::for_id(id))
    }

    pub fn position(&self, id: &str) -> Option<usize> {
        self.selection(id).unique()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_off_and_indexed_lookups_agree_on_exact_unique_query_identity() {
        assert!(QueryPositions::new(["q", "Q", " q "]).is_complete());
        assert!(!QueryPositions::new(["q", "q"]).is_complete());
        assert!(!QueryPositions::new(["q", " "]).is_complete());
        let mut rows = ["Q", "q", "Q", "", "  ", " q ", "Q"].map(String::from);
        for _ in 0..2 {
            let positions = QueryPositions::new(rows.iter().map(String::as_str));
            for id in ["q", " q "] {
                let found = select_query(&rows, id, String::as_str).unique().unwrap();
                assert_eq!(found, id);
                assert!(std::ptr::eq(found, &rows[positions.position(id).unwrap()]));
            }
            for invalid in ["Q", "", "  ", "\t"] {
                assert_eq!(select_query(&rows, invalid, String::as_str), QueryMatch::Invalid);
                assert_eq!(positions.selection(invalid), QueryMatch::Invalid);
                assert_eq!(positions.position(invalid), None);
            }
            assert_eq!(select_query(&rows, "missing", String::as_str), QueryMatch::Missing);
            assert_eq!(positions.selection("missing"), QueryMatch::Missing);
            assert_eq!(positions.position("missing"), None);
            rows.reverse();
        }
    }
}
