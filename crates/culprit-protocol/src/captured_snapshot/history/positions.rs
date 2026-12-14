//! One structural check for a new history capture and a reopened one.
//! Receipt authentication is independent of the number of entries displayed.
use super::{CapturedReadRef, CapturedRecordReference, HistorySource, MAX_CAPTURED_QUERY_HISTORY_ROWS};
use crate::{
    ExportedRecord, ReferenceCoverage, TelemetryStream,
    captured_snapshot::{CapturedReadBinding, CapturedStreamRows},
    invalid_page,
};
use culprit_model::{Result, locate_error};
use std::collections::BTreeSet;

impl TelemetryStream {
    pub fn is_query_history_fragment(self) -> bool {
        matches!(self, Self::QueryRuntime | Self::QueryWaits)
    }
}

impl CapturedReadRef {
    pub(super) fn history_stream(&self) -> Option<&CapturedStreamRows> {
        let [selected] = self.streams.as_slice() else { return None };
        selected.stream.is_query_history_fragment().then_some(selected)
    }

    /// Check all original rows, including those beyond a report's presentation limit.
    pub fn validate_history<'a, 's, S: HistorySource, Row>(
        &'s self,
        source: &'s S,
        stream: TelemetryStream,
        coverage: &ReferenceCoverage,
        read_complete: bool,
        rows: &'a [Row],
        original: impl Fn(&'a Row) -> (&'a CapturedRecordReference, S::Record),
    ) -> Result<super::HistorySelection<'s>> {
        if self.history_stream().is_none_or(|selected| selected.stream != stream) {
            return Err(locate_error!(invalid_page()));
        }
        let mut admission = HistoryAdmission::open(self, source, coverage, read_complete)?;
        admission.population.validate_count(rows.len())?;
        for row in rows {
            let (reference, record) = original(row);
            admission.reserve(reference.row_ordinal())?;
            admission.validate_reference(reference)?;
            admission.binding.validate_canonical_record(reference, &record)?;
        }
        Ok(super::HistorySelection { scope: admission.scope, selected_rows: admission.population.selected })
    }
}

pub(super) struct HistoryAdmission<'a, S> {
    binding: CapturedReadBinding<'a, S>,
    scope: super::HistoryScope<'a>,
    population: Population,
    references_complete: bool,
    positions: BTreeSet<u32>,
}

impl<'a, S: HistorySource> HistoryAdmission<'a, S> {
    pub(super) fn open(
        read: &'a CapturedReadRef,
        source: &'a S,
        coverage: &ReferenceCoverage,
        complete: bool,
    ) -> Result<Self> {
        let selected = read.history_stream().ok_or_else(|| locate_error!(invalid_page()))?;
        let population = Population::new(selected.rows, complete)?;
        let scope = super::HistoryScope::checked(source)?;
        if !coverage.is_valid() {
            return Err(locate_error!(invalid_page()));
        }
        Ok(Self {
            binding: read.bind(source)?,
            scope,
            population,
            references_complete: coverage.complete,
            positions: BTreeSet::new(),
        })
    }

    pub(super) fn admit(&mut self, row: &ExportedRecord<S::Record>, ordinal: u32) -> Result<CapturedRecordReference> {
        self.reserve(ordinal)?;
        let reference = self.binding.reference(row, ordinal)?;
        self.validate_reference(&reference)?;
        Ok(reference)
    }

    fn reserve(&mut self, ordinal: u32) -> Result<()> {
        if self.positions.len() >= self.population.limit() || !self.positions.insert(ordinal) {
            return Err(locate_error!(invalid_page()));
        }
        Ok(())
    }

    fn validate_reference(&self, reference: &CapturedRecordReference) -> Result<()> {
        if self.references_complete && reference.is_informational() {
            return Err(locate_error!(invalid_page()));
        }
        Ok(())
    }

    pub(super) fn finish(self) -> Result<()> {
        self.population.validate_count(self.positions.len())
    }
}

/// A partial read can refer into a large native population. Its retained body
/// always has its own independent limit, regardless of the advertised count.
struct Population {
    selected: u32,
    complete: bool,
}

impl Population {
    fn new(selected: u32, complete: bool) -> Result<Self> {
        if complete && selected as usize > MAX_CAPTURED_QUERY_HISTORY_ROWS {
            return Err(locate_error!(invalid_page()));
        }
        Ok(Self { selected, complete })
    }

    fn limit(&self) -> usize {
        MAX_CAPTURED_QUERY_HISTORY_ROWS.min(self.selected as usize)
    }

    fn validate_count(&self, count: usize) -> Result<()> {
        if count > self.limit() || self.complete && count != self.selected as usize {
            return Err(locate_error!(invalid_page()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn history_body_limit_is_independent_of_native_population_and_completeness() {
        let limit = MAX_CAPTURED_QUERY_HISTORY_ROWS;
        assert!(Population::new(u32::MAX, true).is_err());
        let partial = Population::new(u32::MAX, false).unwrap();
        assert_eq!(partial.limit(), limit);
        assert!(partial.validate_count(limit).is_ok());
        assert!(partial.validate_count(limit + 1).is_err());
        let complete = Population::new(limit as u32, true).unwrap();
        assert!(complete.validate_count(limit).is_ok());
        assert!(complete.validate_count(limit - 1).is_err());
        assert!(Population::new(0, false).unwrap().validate_count(1).is_err());
    }
}
