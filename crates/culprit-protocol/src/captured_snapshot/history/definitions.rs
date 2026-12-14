//! A definition selection is a single stream. Its physical receipts stay bound to the
//! original capture even when a separate runtime or compiler read consumes it.
use super::{CapturedReadRef, HistoryScope, HistorySource, TelemetryStream, invalid_page};
use crate::{
    DiagnosticEvidenceRef,
    query_definitions::{DefinitionSource, QueryDefinition},
};
use culprit_model::{Result, locate_error};
use std::collections::BTreeSet;

pub struct ReferencedQueryDefinition<'a> {
    pub reference: DiagnosticEvidenceRef,
    pub definition: &'a QueryDefinition,
}

pub struct QueryDefinitionEvidence<'a, S> {
    pub source: &'a S,
    pub read: &'a CapturedReadRef,
    pub rows: &'a [ReferencedQueryDefinition<'a>],
    pub selected_rows: u32,
    pub read_complete: bool,
}

// The proof borrows its original source. Ownership of that source never transfers.
impl<S> Copy for QueryDefinitionEvidence<'_, S> {}
impl<S> Clone for QueryDefinitionEvidence<'_, S> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<'a, S> QueryDefinitionEvidence<'a, S>
where
    S: HistorySource + DefinitionSource,
    S::Record: From<&'a QueryDefinition>,
{
    pub fn checked_scope(&self) -> Result<HistoryScope<'a>> {
        let scope = HistoryScope::checked(self.source)?;
        let binding = self.read.bind(self.source)?;
        if self.read.streams.len() != 1
            || self.read.captured_rows(TelemetryStream::QueryDefinitions) != Some(self.selected_rows)
            || self.rows.len() > self.selected_rows as usize
            || self.read_complete && self.rows.len() != self.selected_rows as usize
        {
            return Err(locate_error!(invalid_page()));
        }
        let mut records = BTreeSet::new();
        let mut ordinals = BTreeSet::new();
        for row in self.rows {
            if row.reference.stream != TelemetryStream::QueryDefinitions
                || !records.insert(&row.reference.record_id)
                || !ordinals.insert(row.reference.row_ordinal)
                || !row.definition.is_valid()
                || !row.definition.matches_source(self.source).map_err(|_| locate_error!(invalid_page()))?
            {
                return Err(locate_error!(invalid_page()));
            }
            binding.validate_diagnostic(&row.reference, &row.definition.into())?;
        }
        Ok(scope)
    }

    /// The caller authenticates each parent. A common capture identity can only
    /// authorize a direct definition link under the very same source and manifest.
    pub fn shares_capture_with(&self, source: &S, read: &CapturedReadRef) -> Result<bool>
    where
        S: PartialEq,
    {
        if read.capture != self.read.capture {
            return Ok(false);
        }
        if read.manifest_sha256 != self.read.manifest_sha256
            || read.source_sha256 != self.read.source_sha256
            || source != self.source
        {
            return Err(locate_error!(invalid_page()));
        }
        Ok(true)
    }
}
