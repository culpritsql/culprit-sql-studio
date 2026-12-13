//! One selected Query Store stream. Acquisition, reference coverage and body completeness stay distinct.
use culprit_model::{Result, SourceState, error_detail::CollectionStop, locate_error};

pub const MAX_FRAGMENT_ENTRIES: usize = 256;

pub struct FragmentRead<Read, Description> {
    pub source: String,
    pub selected_rows: u32,
    pub read_complete: bool,
    pub references_complete: bool,
    pub read: Box<Read>,
    pub description: Box<Description>,
    pub collected_from: String,
    pub collected_until: String,
}

impl<Read, Description> FragmentRead<Read, Description> {
    pub(super) fn source_state(&self, observed: usize) -> Result<SourceState> {
        if observed > self.selected_rows as usize || self.read_complete && observed != self.selected_rows as usize {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(if !self.read_complete || !self.references_complete {
            SourceState::Partial
        } else if observed == 0 {
            SourceState::Empty
        } else {
            SourceState::Collected
        })
    }
}

/// Preserve row errors after the displayed prefix without building entries for the whole population.
pub(super) fn entries<Row, Entry>(
    rows: impl ExactSizeIterator<Item = Result<Row>>,
    present: impl Fn(Row) -> Result<Entry>,
) -> Result<Vec<Entry>> {
    let mut entries = Vec::with_capacity(rows.len().min(MAX_FRAGMENT_ENTRIES));
    for row in rows {
        let row = row?;
        if entries.len() < MAX_FRAGMENT_ENTRIES {
            entries.push(present(row)?);
        }
    }
    Ok(entries)
}

#[cfg(test)]
pub(super) fn recorded(selected_rows: u32, read_complete: bool, references_complete: bool) -> FragmentRead<(), ()> {
    FragmentRead {
        source: super::QUERY_STORE.name.into(),
        selected_rows,
        read_complete,
        references_complete,
        read: Box::new(()),
        description: Box::new(()),
        collected_from: "2026-11-11T12:00:00Z".into(),
        collected_until: "2026-11-11T12:00:01Z".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn one_late_invalid_row_rejects_the_read_without_rendering_an_unbounded_prefix() {
        let rendered = Cell::new(0);
        let rows = (0..MAX_FRAGMENT_ENTRIES + 1)
            .map(|row| (row < MAX_FRAGMENT_ENTRIES).then_some(row).ok_or_else(|| CollectionStop::InvalidPage.error()));
        let result = entries(rows, |row| {
            rendered.set(rendered.get() + 1);
            Ok(row)
        });
        assert!(result.is_err());
        assert_eq!(rendered.get(), MAX_FRAGMENT_ENTRIES);
    }

    #[test]
    fn original_counts_and_reference_availability_are_independent() {
        assert!(recorded(1, true, true).source_state(0).is_err());
        assert!(recorded(0, false, false).source_state(1).is_err());
        assert_eq!(recorded(1, true, false).source_state(1).unwrap(), SourceState::Partial);
        assert_eq!(recorded(1, false, true).source_state(1).unwrap(), SourceState::Partial);
        assert_eq!(recorded(1, true, true).source_state(1).unwrap(), SourceState::Collected);
    }
}
