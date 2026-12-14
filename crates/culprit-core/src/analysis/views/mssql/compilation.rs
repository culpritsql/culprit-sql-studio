//! Bind Query Store compilation observations and definitions to the owner's pure interpreter.
use culprit_model::Result;
use culprit_model::coverage::SourceOutcome;
use culprit_mssql::query_store::compilation::report::{
    CompilationReport,
    evidence::{BoundCompilation, QualifiedCompilation},
};

mod comparison;
#[cfg(test)]
pub(crate) mod policy {
    pub(crate) mod tests;
}
pub use comparison::compare;
#[cfg(test)]
mod definitions {
    mod tests;
}
#[cfg(test)]
mod timings;
pub use super::query_store_definitions::{QueryStoreDefinitionEvidence, QueryStoreDefinitionRecord};

/// Native compiler history and an optional independently authenticated definition selection. Definition intervals
/// remain runtime history; only the original compiler context supplies native compiler read bounds.
#[derive(Clone, Copy)]
pub struct CompilationEvidence<'a> {
    pub engine: culprit_model::engine_access::EngineAccess,
    pub context: Option<&'a culprit_protocol::NativeReadContext>,
    pub observations: &'a [&'a crate::Observation],
    pub source: Option<&'a SourceOutcome>,
    pub definitions: Option<QueryStoreDefinitionEvidence<'a>>,
}

pub fn explain(input: CompilationEvidence<'_>) -> Result<CompilationReport> {
    qualify(input)?.explain(None)
}

pub fn qualify(input: CompilationEvidence<'_>) -> Result<QualifiedCompilation<'_>> {
    check_definition_binding(input.context, input.observations, input.source, input.definitions)?.qualify(input.engine)
}

pub fn check_definition_binding<'a>(
    context: Option<&'a culprit_protocol::NativeReadContext>,
    observations: &'a [&'a crate::Observation],
    source: Option<&'a SourceOutcome>,
    evidence: Option<QueryStoreDefinitionEvidence<'a>>,
) -> Result<BoundCompilation<'a>> {
    let definitions = evidence.map(|evidence| evidence.for_compiler(context)).transpose()?;
    BoundCompilation::bind(context, observations.iter().copied(), source, definitions.as_ref())
}

#[cfg(test)]
pub(crate) mod tests;
