//! Receipt identity is independent of native row identity. One original must use one kind of
//! position and one owner. Distinct statements cannot occupy the same captured position.

use std::collections::BTreeSet;

use super::{CompletedSpillDefinitionRow, CompletedSpillReference, CompletedSpillRuntimeRow, invalid};
use crate::plan_cache::runtime::read::{
    StatementInput, StatementSource, cached_statement_read_id, cached_statement_read_key,
};
use culprit_model::{Result, SourceOutcome, locate_error};
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext, captured_snapshot::population};

pub struct SpillEvidence<'a, Source, Row> {
    /// The actual original read owner's opaque identity, independent of native member/counter continuity.
    pub read_id: &'a str,
    pub source: &'a Source,
    pub rows: &'a [Row],
    pub sources: &'a [SourceOutcome],
    pub read_complete: bool,
}

type ProjectedRow<'a, Value> = Result<(&'a str, &'a str, Value)>;

pub struct BoundRows<'a, Value> {
    context: NativeReadContext,
    native_rows: u32,
    rows: Vec<Value>,
    sources: &'a [SourceOutcome],
    read_complete: bool,
}

impl<'a, S: StatementSource, Row: AsRef<CompletedSpillReference>> SpillEvidence<'a, S, Row> {
    pub fn runtime(
        self,
        project: impl Fn(&'a Row, &'a S) -> ProjectedRow<'a, CompletedSpillRuntimeRow<'a>>,
    ) -> Result<BoundRows<'a, CompletedSpillRuntimeRow<'a>>> {
        self.bind(StatementInput::Runtime, project)
    }

    pub fn definitions(
        self,
        project: impl Fn(&'a Row, &'a S) -> ProjectedRow<'a, CompletedSpillDefinitionRow<'a>>,
    ) -> Result<BoundRows<'a, CompletedSpillDefinitionRow<'a>>> {
        self.bind(StatementInput::Definitions, project)
    }

    /// Check the cache owner, captured positions and complete declared population in that order.
    /// Each row must supply its authenticated source and native key, including undisplayed rows.
    fn bind<Value>(
        self,
        role: StatementInput,
        project: impl Fn(&'a Row, &'a S) -> ProjectedRow<'a, Value>,
    ) -> Result<BoundRows<'a, Value>> {
        let read = role.snapshot(self.source).ok_or_else(|| locate_error!(invalid()))?;
        let records = read.snapshot.records;
        if self.rows.len() > records as usize {
            return Err(locate_error!(invalid()));
        }
        let context = read.read_context().map_err(|_| locate_error!(invalid()))?;
        let read_key = cached_statement_read_key(self.read_id, self.source).map_err(|_| locate_error!(invalid()))?;
        if let Some(capture) = original(&read_key, records, self.rows.iter().map(AsRef::as_ref))?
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
        population::validate(&read.snapshot.sources, self.read_complete, keys, Some(self.sources))?;
        Ok(BoundRows { context, native_rows: records, rows, sources: self.sources, read_complete: self.read_complete })
    }
}

pub fn explain(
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

fn original<'a>(
    read_key: &str,
    records: u32,
    positions: impl Iterator<Item = &'a CompletedSpillReference>,
) -> Result<Option<DiagnosticCaptureRef>> {
    let mut capture = None;
    let mut ordinals = BTreeSet::new();
    for (index, position) in positions.enumerate() {
        if !position.is_valid_with(DiagnosticEvidenceRef::is_valid) || index >= records as usize {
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
