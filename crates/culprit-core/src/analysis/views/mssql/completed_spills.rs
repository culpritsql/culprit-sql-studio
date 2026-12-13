//! Bind completed-spill runtime and definition receipts to the owner's pure interpreter.
use crate::telemetry::NativeDataset;
use crate::telemetry::*;
use culprit_model::coverage::{SourceOutcome, SourceState};
use culprit_model::{Result, locate_error};
use culprit_mssql::plan_cache::runtime::spills_report::{
    self as owner, CompletedSpillDefinitionRow, CompletedSpillRenderInput, CompletedSpillRuntimeRow, invalid,
};
use culprit_mssql::plan_cache::runtime::spills_report::{CompletedSpillReference, CompletedSpillReport};
use culprit_mssql_portable::capture::MssqlDataset;
use std::collections::{BTreeMap, BTreeSet};

mod native;
mod records;
pub use native::{explain_read, explain_snapshot};
pub use records::CompletedSpillRecord;
#[cfg(test)]
pub(crate) mod tests;
mod validation;

pub struct CompletedSpillEvidence<'a> {
    /// The actual original read owner's opaque identity, independent of native member/counter continuity.
    pub read_id: &'a str,
    pub source: &'a CollectionDescription,
    pub rows: &'a [CompletedSpillRecord<'a>],
    pub sources: &'a [SourceOutcome],
    pub read_complete: bool,
}

pub fn explain(
    runtime: CompletedSpillEvidence<'_>,
    definitions: Option<CompletedSpillEvidence<'_>>,
) -> Result<CompletedSpillReport> {
    let context =
        validation::capture(&runtime, SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedRuntime)))?;
    let definition_context = definitions
        .as_ref()
        .map(|input| {
            validation::capture(
                input,
                input
                    .source
                    .observation
                    .snapshot()
                    .filter(|snapshot| {
                        matches!(
                            snapshot.dataset,
                            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions))
                                | SnapshotDataset::RetainedPlans
                        )
                    })
                    .ok_or_else(|| locate_error!(invalid()))?
                    .dataset,
            )
        })
        .transpose()?;
    let mut def_rows = Vec::new();
    for row in definitions.as_ref().into_iter().flat_map(|input| input.rows) {
        let record = row.definition().ok_or_else(|| locate_error!(invalid()))?;
        let (context, statement) = match &record.fact {
            ObjectDefinitionFact::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::MssqlCachedDefinition(definition),
            )) => (&definition.context, &definition.statement),
            ObjectDefinitionFact::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::MssqlRetainedPlan(definition),
            )) => (&definition.context, &definition.statement),
            _ => return Err(locate_error!(invalid())),
        };
        def_rows.push(CompletedSpillDefinitionRow { context, statement, reference: &row.reference });
    }
    let runtime_rows = runtime
        .rows
        .iter()
        .map(|row| {
            let sample = row.runtime().ok_or_else(|| locate_error!(invalid()))?;
            Ok(CompletedSpillRuntimeRow { reference: &row.reference, sample })
        })
        .collect::<Result<Vec<_>>>()?;
    let native_rows = runtime.source.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?.records;
    owner::render(CompletedSpillRenderInput {
        context,
        rows: &runtime_rows,
        sources: runtime.sources,
        read_complete: runtime.read_complete,
        native_rows,
        definition_context,
        definitions: &def_rows,
        definition_sources: definitions.as_ref().map_or(&[], |input| input.sources),
        definition_read_complete: definitions.as_ref().map(|input| input.read_complete),
    })
}
