//! A local original and a scan's retained copy use the same positions and interpretation.
//! An independent native read uses its own opaque key and never invents archive receipts.
use super::{
    CompletedSpillDefinitionRow, CompletedSpillReference, CompletedSpillRenderInput, CompletedSpillReport,
    CompletedSpillRuntimeRow, invalid, native_source_outcomes, render,
};
use crate::{
    facts::snapshot::FactIn,
    plan_cache::{
        definitions::scope::OriginalDefinitions,
        runtime::read::{
            CachedRuntimeRead, RuntimeSample, StatementInput, StatementSource, cached_statement_read_id,
            cached_statement_read_key, valid_cache_target,
        },
    },
};
use culprit_model::{MeasurementScope, Result, error_detail::DeliveryProblem, ids::valid_evidence_key, locate_error};
use culprit_protocol::{
    DiagnosticEvidenceRef, NativeReadContext, NativeRecordIdentity, capture_digest,
    captured_snapshot::{CapturedPopulation, CapturedSnapshotRead, population},
    own_cached_statements::OwnCachedStatements as _,
    own_rows::{HostRow, StoredRow},
    saved_report::{OwnRead, SavedObjectDefinitions},
};
use std::collections::BTreeMap;

pub(super) fn observation_key(row: &impl RuntimeSample) -> Result<String> {
    let identity = row.sample_identity();
    capture_digest(&NativeRecordIdentity::Operational {
        source: identity.source.as_str().to_owned(),
        key: identity.key.to_owned(),
    })
    .map_err(|_| locate_error!(invalid()))
}

pub fn explain_read<S: StatementSource, Row: RuntimeSample + Clone>(
    read: &CachedRuntimeRead<S, Row>,
) -> Result<CompletedSpillReport>
where
    S::Record: From<Row>,
{
    let positions = match read.captured_references().map_err(|_| locate_error!(invalid()))? {
        Some(references) => captured(references),
        None => {
            let read_key = read.read_key()?;
            read.observations
                .iter()
                .map(|row| {
                    Ok(CompletedSpillReference::NativeRead {
                        read_key: read_key.clone(),
                        observation_key: observation_key(row)?,
                    })
                })
                .collect::<Result<Vec<_>>>()?
        }
    };
    report(&read.description, &read.observations, read.read_complete, &positions)
}

pub fn explain_captured<S, Row>(read: &CapturedSnapshotRead<S, Row>) -> Result<CompletedSpillReport>
where
    S: StatementSource + CapturedPopulation<Row>,
    Row: RuntimeSample + Clone,
    S::Record: From<Row>,
{
    if !CachedRuntimeRead::<S, Row>::accepts_rows(&read.description, &read.observations, read.read_complete) {
        return Err(locate_error!(invalid()));
    }
    let references = read.captured_references().map_err(|_| locate_error!(invalid()))?;
    report(&read.description, &read.observations, read.read_complete, &captured(references))
}

pub(crate) fn explain_saved_with_definitions<Source, Row>(
    read: &OwnRead<'_, FactIn<Row>, Source>,
    definitions: Option<&SavedObjectDefinitions<'_, FactIn<Row>, Source>>,
) -> Result<CompletedSpillReport>
where
    Source: StatementSource + OriginalDefinitions,
    Row: HostRow<Source = Source>,
{
    if let Some(definitions) = definitions
        && definitions.capture.capture == read.capture.capture
    {
        return Err(DeliveryProblem::InvalidContract.error());
    }
    if let Some(runtime_source) = read.description {
        StatementInput::Runtime.snapshot(runtime_source).ok_or_else(|| locate_error!(invalid()))?;
    }
    explain_saved_inner::<Source, Row>(read, definitions)
}

fn explain_saved_inner<Source, Row: HostRow>(
    read: &OwnRead<'_, FactIn<Row>, Source>,
    definitions: Option<&SavedObjectDefinitions<'_, FactIn<Row>, Source>>,
) -> Result<CompletedSpillReport>
where
    FactIn<Row>: SavedDefinitionBinder<Source>,
{
    if read.scope.is_some()
        || read.execution.is_some()
        || !valid_cache_target(&read.context.target)
        || !valid_evidence_key(read.source)
        || !read.header().is_valid()
        || !read.context.is_valid()
        || !read.context.partition.is_qualified_for(&read.context.target)
    {
        return Err(locate_error!(invalid()));
    }
    let read_key = cached_statement_read_id(&read.capture.capture)?;
    let rows_for_validation = read.rows.iter().map(|row| {
        if !StoredRow::is_valid(row)
            || !row.sample.is_plain_at(MeasurementScope::Database)
            || row.cached_runtime().is_none()
        {
            return Err(locate_error!(invalid()));
        }
        Ok((row.sample.source.as_str(), row.sample.key))
    });
    population::validate(&read.header().sources, read.is_complete(), rows_for_validation, None)
        .map_err(|_| locate_error!(invalid()))?;
    let references = if !read.rows.is_empty() && read.rows.iter().all(|row| row.receipt.is_some()) {
        let refs = captured(read.rows.iter().filter_map(|row| row.receipt.clone()).collect());
        if let Some(capture) = super::binding::original(&read_key, read.records, refs.iter())?
            && read_key != cached_statement_read_id(&capture.capture).map_err(|_| locate_error!(invalid()))?
        {
            return Err(locate_error!(invalid()));
        }
        refs
    } else {
        read.rows
            .iter()
            .map(|row| {
                Ok(CompletedSpillReference::NativeRead {
                    read_key: read_key.clone(),
                    observation_key: observation_key(row)?,
                })
            })
            .collect::<Result<Vec<_>>>()?
    };
    let context = NativeReadContext { database_writable: None, ..read.context.clone() };
    let mut counts = BTreeMap::<&str, usize>::new();
    let mut rows = Vec::with_capacity(read.rows.len());
    for (row, reference) in read.rows.iter().zip(&references) {
        *counts.entry(row.sample.source.as_str()).or_default() += 1;
        rows.push(CompletedSpillRuntimeRow {
            reference,
            sample: row.cached_runtime().ok_or_else(|| locate_error!(invalid()))?,
        });
    }
    let sources = native_source_outcomes(&read.header().sources, &counts, read.is_complete())?;
    let bound_defs = definitions.map(FactIn::<Row>::bind_definitions).transpose()?;
    let def_rows: Vec<CompletedSpillDefinitionRow<'_>> = match &bound_defs {
        Some(bound) => bound
            .statements
            .iter()
            .zip(&bound.references)
            .map(|(statement, reference)| {
                let (context, payload) = statement.statement();
                CompletedSpillDefinitionRow { context, statement: payload, reference }
            })
            .collect(),
        None => Vec::new(),
    };
    let (definition_context, definition_sources, definition_read_complete) = match (&bound_defs, definitions) {
        (Some(bound), Some(defs)) => (Some(bound.context.clone()), defs.sources.as_slice(), Some(defs.read_complete)),
        _ => (None, [].as_slice(), None),
    };
    render(CompletedSpillRenderInput {
        context,
        rows: &rows,
        sources: &sources,
        read_complete: read.is_complete(),
        native_rows: read.records,
        definitions: &def_rows,
        definition_sources,
        definition_context,
        definition_read_complete,
    })
}

struct BoundDefinitions<'a> {
    context: NativeReadContext,
    statements: Vec<crate::plan_capture::StoredStatement<'a>>,
    references: Vec<CompletedSpillReference>,
}

trait SavedDefinitionBinder<Source>: Sized {
    fn bind_definitions<'a>(definitions: &'a SavedObjectDefinitions<'a, Self, Source>) -> Result<BoundDefinitions<'a>>;
}

impl<Source, Row> SavedDefinitionBinder<Source> for FactIn<Row>
where
    Source: StatementSource + OriginalDefinitions,
    Row: HostRow<Source = Source>,
{
    fn bind_definitions<'a>(definitions: &'a SavedObjectDefinitions<'a, Self, Source>) -> Result<BoundDefinitions<'a>> {
        let def_read =
            StatementInput::Definitions.snapshot(definitions.source).ok_or_else(|| locate_error!(invalid()))?;
        let records = def_read.snapshot.records;
        if definitions.rows.len() > records as usize {
            return Err(locate_error!(invalid()));
        }
        let context = def_read.read_context().map_err(|_| locate_error!(invalid()))?;
        let read_id = cached_statement_read_id(&definitions.capture.capture).map_err(|_| locate_error!(invalid()))?;
        let read_key = cached_statement_read_key(&read_id, definitions.source).map_err(|_| locate_error!(invalid()))?;
        let references = definitions
            .rows
            .iter()
            .map(|row| match &row.receipt {
                Some(receipt) => Ok(CompletedSpillReference::Captured { reference: Box::new(receipt.clone()) }),
                None => {
                    let key = capture_digest(&NativeRecordIdentity::ObjectDefinition {
                        source: row.source.to_owned(),
                        key: row.key.to_owned(),
                    })
                    .map_err(|_| locate_error!(invalid()))?;
                    Ok(CompletedSpillReference::NativeRead { read_key: read_key.clone(), observation_key: key })
                }
            })
            .collect::<Result<Vec<_>>>()?;
        if let Some(capture) = super::binding::original(&read_key, records, references.iter())?
            && read_id != cached_statement_read_id(&capture.capture).map_err(|_| locate_error!(invalid()))?
        {
            return Err(locate_error!(invalid()));
        }
        let mut statements = Vec::with_capacity(definitions.rows.len());
        for row in &definitions.rows {
            let statement = row
                .fact
                .cached_statement(definitions.source)
                .map_err(|_| locate_error!(invalid()))?
                .ok_or_else(|| locate_error!(invalid()))?;
            statements.push(statement);
        }
        let keys = definitions.rows.iter().map(|row| Ok((row.source, row.key)));
        population::validate(&def_read.snapshot.sources, definitions.read_complete, keys, Some(&definitions.sources))?;
        Ok(BoundDefinitions { context, statements, references })
    }
}

fn captured(references: Vec<DiagnosticEvidenceRef>) -> Vec<CompletedSpillReference> {
    references
        .into_iter()
        .map(|reference| CompletedSpillReference::Captured { reference: Box::new(reference) })
        .collect()
}

fn report(
    description: &impl StatementSource,
    observations: &[impl RuntimeSample],
    read_complete: bool,
    references: &[CompletedSpillReference],
) -> Result<CompletedSpillReport> {
    if references.len() != observations.len() {
        return Err(locate_error!(invalid()));
    }
    let read = description.statement_snapshot().ok_or_else(|| locate_error!(invalid()))?;
    let context = read.read_context().map_err(|_| locate_error!(invalid()))?;
    let mut counts = BTreeMap::<&str, usize>::new();
    let mut rows = Vec::with_capacity(observations.len());
    for (row, reference) in observations.iter().zip(references) {
        *counts.entry(row.sample_identity().source.as_str()).or_default() += 1;
        rows.push(CompletedSpillRuntimeRow {
            reference,
            sample: row.cached_runtime().ok_or_else(|| locate_error!(invalid()))?,
        });
    }
    let sources = native_source_outcomes(&read.snapshot.sources, &counts, read_complete)?;
    render(CompletedSpillRenderInput {
        context,
        rows: &rows,
        sources: &sources,
        read_complete,
        native_rows: read.snapshot.records,
        definitions: &[],
        definition_sources: &[],
        definition_context: None,
        definition_read_complete: None,
    })
}
