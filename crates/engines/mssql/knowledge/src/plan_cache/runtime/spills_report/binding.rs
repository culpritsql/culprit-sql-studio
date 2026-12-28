//! Receipt identity is independent of native row identity. One original must use one kind of
//! position and one owner. Distinct statements cannot occupy the same captured position.

use std::collections::BTreeSet;

use super::{CompletedSpillDefinitionRow, CompletedSpillReference, CompletedSpillRuntimeRow, invalid};
use crate::plan_cache::runtime::read::{
    StatementInput, StatementSource, cached_statement_read_id, cached_statement_read_key,
};
use culprit_model::{Result, SourceOutcome, locate_error};
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext, captured_snapshot::population};

mod records;
pub use records::SpillRecord;

pub struct SpillEvidence<'a, S: StatementSource> {
    /// The actual original read owner's opaque identity, independent of native member/counter continuity.
    pub read_id: String,
    pub source: &'a S,
    pub rows: Vec<SpillRecord<'a, S>>,
    pub sources: Vec<SourceOutcome>,
    pub read_complete: bool,
}

type ProjectedRow<'a, Value> = Result<(&'a str, &'a str, Value)>;

struct BoundRows<'a, Value> {
    context: NativeReadContext,
    native_rows: u32,
    rows: Vec<Value>,
    sources: &'a [SourceOutcome],
    read_complete: bool,
}

impl<'a, S: StatementSource> SpillEvidence<'a, S> {
    /// Bind each input to its declared role before interpreting any spill metrics.
    pub fn explain(self, definitions: Option<Self>) -> Result<super::CompletedSpillReport> {
        let runtime = self.bind(StatementInput::Runtime, SpillRecord::runtime)?;
        let definitions = definitions
            .as_ref()
            .map(|input| input.bind(StatementInput::Definitions, SpillRecord::definition))
            .transpose()?;
        explain(runtime, definitions)
    }

    /// Check the cache owner, captured positions and complete declared population in that order.
    /// Each row must supply its authenticated source and native key, including undisplayed rows.
    fn bind<'r, Value>(
        &'r self,
        role: StatementInput,
        project: impl Fn(&'r SpillRecord<'a, S>, &S) -> ProjectedRow<'r, Value>,
    ) -> Result<BoundRows<'r, Value>> {
        let read = role.snapshot(self.source).ok_or_else(|| locate_error!(invalid()))?;
        let records = read.snapshot.records;
        if self.rows.len() > records as usize {
            return Err(locate_error!(invalid()));
        }
        let context = read.read_context().map_err(|_| locate_error!(invalid()))?;
        let read_key = cached_statement_read_key(&self.read_id, self.source).map_err(|_| locate_error!(invalid()))?;
        if let Some(capture) = original(&read_key, records, self.rows.iter().map(|row| &row.reference))?
            && self.read_id != cached_statement_read_id(&capture.capture).map_err(|_| locate_error!(invalid()))?
        {
            return Err(locate_error!(invalid()));
        }
        let mut rows = Vec::with_capacity(self.rows.len());
        let keys = self.rows.iter().map(|record| {
            let (source, key, value) = project(record, self.source)?;
            rows.push(value);
            Ok((source, key))
        });
        population::validate(&read.snapshot.sources, self.read_complete, keys, Some(&self.sources))?;
        Ok(BoundRows { context, native_rows: records, rows, sources: &self.sources, read_complete: self.read_complete })
    }
}

fn explain(
    runtime: BoundRows<'_, CompletedSpillRuntimeRow<'_>>,
    definitions: Option<BoundRows<'_, CompletedSpillDefinitionRow<'_>>>,
) -> Result<super::CompletedSpillReport> {
    let (definition_context, def_rows, definition_sources, definition_read_complete) = match definitions {
        Some(read) => (Some(read.context), read.rows, read.sources, Some(read.read_complete)),
        None => (None, Vec::new(), [].as_slice(), None),
    };
    super::render(super::CompletedSpillRenderInput {
        context: runtime.context,
        rows: &runtime.rows,
        sources: runtime.sources,
        read_complete: runtime.read_complete,
        native_rows: runtime.native_rows,
        definition_context,
        definitions: &def_rows,
        definition_sources,
        definition_read_complete,
    })
}

pub(super) fn original<'a>(
    read_key: &str,
    records: u32,
    positions: impl Iterator<Item = &'a CompletedSpillReference>,
) -> Result<Option<DiagnosticCaptureRef>> {
    let mut capture = None;
    let mut ordinals = BTreeSet::new();
    for (index, position) in positions.enumerate() {
        if !position.is_valid_with(DiagnosticEvidenceRef::can_be_opened) || index >= records as usize {
            return Err(locate_error!(invalid()));
        }
        match position {
            CompletedSpillReference::Captured { reference } => {
                if index == 0 {
                    capture = Some(reference.capture_ref());
                }
                if !capture.as_ref().is_some_and(|owner| reference.belongs_to(owner))
                    || reference.row_ordinal >= records
                    || !ordinals.insert(reference.row_ordinal)
                {
                    return Err(locate_error!(invalid()));
                }
            }
            CompletedSpillReference::NativeRead { read_key: actual, .. } => {
                if capture.is_some() || actual != read_key {
                    return Err(locate_error!(invalid()));
                }
            }
        }
    }
    Ok(capture)
}
