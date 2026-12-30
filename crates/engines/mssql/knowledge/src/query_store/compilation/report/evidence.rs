//! Bind the original Query Store rows and their optional statement receipts once.
//! Admission applies even when the reader could not establish a native clock or namespace.
use super::{
    BoundCompilationCase, CompilationBaseline, CompilationComparisonReport, CompilationReport, DefinitionIndex,
    InterpretedCompilation, NativeReadContext, QueryStoreDefinitionRead, Result, SourceOutcome, bind_cases,
    compare_cases, explain_cases, interpret, invalid,
};
use crate::query_store::compilation::{
    baseline::compilation_context_is_valid,
    capture::{CompilationSample, recorded_query_ids},
};
use culprit_model::engine_access::EngineAccess;
use culprit_protocol::{
    captured_snapshot::history::{HistorySource, definitions::QueryDefinitionEvidence},
    query_definitions::{DefinitionSource, QueryDefinition},
};

pub struct BoundCompilation<'a> {
    context: Option<&'a NativeReadContext>,
    source: Option<&'a SourceOutcome>,
    definitions: Option<QueryStoreDefinitionRead>,
    cases: Vec<BoundCompilationCase<'a>>,
}

impl<'a> BoundCompilation<'a> {
    pub fn bind<Row: CompilationSample + 'a, S>(
        context: Option<&'a NativeReadContext>,
        rows: impl ExactSizeIterator<Item = &'a Row> + Clone,
        source: Option<&'a SourceOutcome>,
        definitions: Option<QueryDefinitionEvidence<'a, S>>,
    ) -> Result<Self>
    where
        S: HistorySource + DefinitionSource,
        S::Record: From<&'a QueryDefinition>,
    {
        let query_ids = recorded_query_ids(context, rows.clone().filter_map(|row| row.compilation()))?;
        let definitions =
            definitions.map(|input| DefinitionIndex::for_compiler(input, context, &query_ids)).transpose()?;
        Self::with_definitions(context, rows, source, definitions)
    }

    /// A scan reads no definitions of its own beside what it says about compiling.
    pub fn without_definitions<Row: CompilationSample + 'a>(
        context: Option<&'a NativeReadContext>,
        rows: impl ExactSizeIterator<Item = &'a Row> + Clone,
        source: Option<&'a SourceOutcome>,
    ) -> Result<Self> {
        Self::with_definitions(context, rows, source, None)
    }

    fn with_definitions<Row: CompilationSample + 'a>(
        context: Option<&'a NativeReadContext>,
        rows: impl ExactSizeIterator<Item = &'a Row> + Clone,
        source: Option<&'a SourceOutcome>,
        definitions: Option<DefinitionIndex<'a>>,
    ) -> Result<Self> {
        if context.is_some_and(|context| !compilation_context_is_valid(context)) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let cases = bind_cases(rows, definitions.as_ref(), source)?;
        Ok(Self { context, source, definitions: definitions.as_ref().map(DefinitionIndex::report), cases })
    }

    pub fn qualify(self, engine: EngineAccess) -> Result<QualifiedCompilation<'a>> {
        engine.require_owner(crate::ID)?;
        Ok(self.qualify_own())
    }

    pub(crate) fn qualify_own(self) -> QualifiedCompilation<'a> {
        QualifiedCompilation {
            context: self.context,
            source: self.source,
            definitions: self.definitions,
            cases: self.cases.into_iter().map(interpret).collect(),
        }
    }
}

/// Both views borrow the same interpreted cases. Comparison preserves original
/// row order for issue precedence before the display report sorts the entries.
pub struct QualifiedCompilation<'a> {
    context: Option<&'a NativeReadContext>,
    source: Option<&'a SourceOutcome>,
    definitions: Option<QueryStoreDefinitionRead>,
    cases: Vec<InterpretedCompilation<'a>>,
}

impl QualifiedCompilation<'_> {
    pub fn compare(&self, previous: &CompilationBaseline) -> Result<CompilationComparisonReport> {
        compare_cases(self.context, &self.cases, self.source, previous)
    }

    pub fn explain(self, previous: Option<&CompilationBaseline>) -> Result<CompilationReport> {
        let comparison = previous.map(|baseline| self.compare(baseline)).transpose()?;
        Ok(explain_cases(self.cases, self.source, self.definitions, comparison))
    }
}
