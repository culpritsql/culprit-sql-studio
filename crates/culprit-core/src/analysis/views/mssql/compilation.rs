//! Bind Query Store compilation observations and definitions to the owner's pure interpreter.
use culprit_model::coverage::SourceOutcome;
use culprit_model::{Result, locate_error};
use culprit_mssql::query_store::compilation::report::CompilationReport;
use culprit_mssql::query_store::compilation::{
    report::{self as owner, BoundCompilationCase, CompilationRow},
    view::invalid,
};
use culprit_mssql::query_store::definitions::binding::DefinitionIndex;
use culprit_mssql_portable::reports::compilation::QueryStoreDefinitionRead;

mod comparison;
#[cfg(test)]
pub(crate) mod policy;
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
    qualify(input).map(QualifiedCompilation::explain)
}

/// A checked compiler snapshot with the selected definition receipts bound to its exact statements.
pub struct QualifiedCompilation<'a> {
    source: Option<&'a SourceOutcome>,
    definitions: Option<QueryStoreDefinitionRead>,
    cases: Vec<BoundCompilationCase<'a>>,
}

pub fn qualify(input: CompilationEvidence<'_>) -> Result<QualifiedCompilation<'_>> {
    check_definition_binding(input.context, input.observations, input.source, input.definitions)?.qualify(input.engine)
}

/// Definition receipts and observations are checked before selecting the source's policy.
pub struct BoundCompilationEvidence<'a> {
    context: Option<&'a culprit_protocol::NativeReadContext>,
    source: Option<&'a SourceOutcome>,
    definitions: Option<QueryStoreDefinitionRead>,
    cases: Vec<BoundCompilationCase<'a>>,
}

pub fn check_definition_binding<'a>(
    context: Option<&'a culprit_protocol::NativeReadContext>,
    observations: &'a [&'a crate::Observation],
    source: Option<&'a SourceOutcome>,
    evidence: Option<QueryStoreDefinitionEvidence<'a>>,
) -> Result<BoundCompilationEvidence<'a>> {
    owner::validate_context(context)?;
    let definitions = evidence.map(|evidence| evidence.for_compiler(context)).transpose()?;
    let cases = bind_cases(observations, source, definitions.as_ref())?;
    Ok(BoundCompilationEvidence {
        context,
        source,
        definitions: definitions.as_ref().map(DefinitionIndex::report),
        cases,
    })
}

impl<'a> BoundCompilationEvidence<'a> {
    pub fn qualify(self, engine: culprit_model::engine_access::EngineAccess) -> Result<QualifiedCompilation<'a>> {
        if let Some(context) = self.context {
            engine.require_owner(context.target.engine())?;
        }
        Ok(QualifiedCompilation { source: self.source, definitions: self.definitions, cases: self.cases })
    }
}

impl QualifiedCompilation<'_> {
    pub fn explain(self) -> CompilationReport {
        owner::explain_cases(self.cases, self.source, self.definitions)
    }
}

fn bind_cases<'a>(
    observations: &[&'a crate::Observation],
    source: Option<&SourceOutcome>,
    definitions: Option<&DefinitionIndex<'a>>,
) -> Result<Vec<BoundCompilationCase<'a>>> {
    owner::check_row_limit(observations.len())?;
    let rows = observations
        .iter()
        .map(|observation| {
            if !observation.is_valid() {
                return Err(locate_error!(invalid()));
            }
            let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::MssqlQueryCompilation(native),
            )) = &observation.body
            else {
                return Err(locate_error!(invalid()));
            };
            Ok(CompilationRow { source: &observation.source, key: &observation.key, native })
        })
        .collect::<Result<Vec<_>>>()?;
    owner::bind_cases(rows, definitions, source)
}

#[cfg(test)]
pub(crate) mod tests;
