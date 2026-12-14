//! A local original and a scan's retained copy use the same positions and interpretation.
//! An independent native read uses its own opaque key and never invents archive receipts.
use super::{
    CompletedSpillReference, CompletedSpillRenderInput, CompletedSpillReport, CompletedSpillRuntimeRow, invalid,
    native_source_outcomes, render,
};
use crate::plan_cache::runtime::read::{CachedRuntimeRead, RuntimeSample, StatementSource};
use culprit_model::{Result, locate_error};
use culprit_protocol::{
    DiagnosticEvidenceRef, NativeRecordIdentity, capture_digest,
    captured_snapshot::{CapturedPopulation, CapturedSnapshotRead},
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
