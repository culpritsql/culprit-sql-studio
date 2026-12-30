//! Compile counters out of a saved capture. It names its queries, and their statements were saved with a query history.
use super::{
    MssqlQueryCompilation,
    capture::{CompilationSnapshot, EditableCompilationSample, recorded_query_ids},
    report::bind_cases,
    view::{invalid, lacks_its_statement},
};
use crate::query_store::definitions::binding::DefinitionIndex;
use culprit_model::{LocalizedText, Result, SourceOutcome, SourceState, locate_error, message};
use culprit_protocol::{
    NativeReadContext,
    captured_snapshot::history::{HistorySource, definitions::QueryDefinitionEvidence},
    query_definitions::{DefinitionSource, QueryDefinition},
};

/// The counters with the statements that belong to them, and how much of the read the check can judge by them.
pub(crate) fn read<'a, Row, Source>(
    context: NativeReadContext,
    rows: impl ExactSizeIterator<Item = &'a Row> + Clone,
    outcome: SourceOutcome,
    statements: Option<QueryDefinitionEvidence<'a, Source>>,
) -> Result<(CompilationSnapshot<Row>, SourceOutcome)>
where
    Row: EditableCompilationSample + Clone + 'a,
    Source: HistorySource<Record: From<&'a QueryDefinition>> + DefinitionSource,
{
    let query_ids = recorded_query_ids(Some(&context), rows.clone().filter_map(|row| row.compilation()))?;
    let saved = statements.map(|saved| DefinitionIndex::for_compiler(saved, Some(&context), &query_ids)).transpose()?;
    let cases = bind_cases(rows.clone(), saved.as_ref(), Some(&outcome))?;
    let counted: Vec<_> = cases.iter().map(|case| case.with_statement()).collect();
    let outcome = judged(outcome, &counted);
    let read = CompilationSnapshot {
        source: crate::read_sources::query_store::QUERY_COMPILATION.id.into(),
        observed_from: context.observed_from.clone(),
        observed_until: context.observed_until.clone(),
        context: Some(context),
        observations: rows.zip(counted).map(|(row, counted)| completed(row, counted)).collect::<Result<_>>()?,
    };
    Ok((read, outcome))
}

/// The saved row itself, with the statement that belongs to its counters.
fn completed<Row: EditableCompilationSample + Clone>(row: &Row, counted: MssqlQueryCompilation) -> Result<Row> {
    let mut row = row.clone();
    *row.compilation_mut().ok_or_else(|| locate_error!(invalid()))? = counted;
    if row.is_valid() { Ok(row) } else { Err(locate_error!(invalid())) }
}

/// Without its statement, an expensive query can't be judged, and the read must not look as if all were fine.
fn judged(mut outcome: SourceOutcome, counted: &[MssqlQueryCompilation]) -> SourceOutcome {
    if outcome.state == SourceState::Collected && counted.iter().any(lacks_its_statement) {
        outcome.state = SourceState::Partial;
        outcome.reason = Some(LocalizedText::new(message!("evidence.compilation_policy_statement")));
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::query_store::compilation::report::tests::sample;
    use culprit_model::{SourceId, plan::DefinitionPayload, workload::StatementOrigin};

    #[test]
    fn a_costly_query_without_its_statement_leaves_the_read_partial_and_says_why() {
        let grammar = culprit_mssql_portable::PROFILE.grammar();
        let text = |text| DefinitionPayload::sql_with_grammar(text, grammar);
        let costly = MssqlQueryCompilation { average_duration_us: 500_000.0, ..sample(10) };
        let judge = |state, counted: MssqlQueryCompilation| {
            let source = SourceId::from_static(crate::read_sources::query_store::QUERY_COMPILATION.id);
            let outcome = judged(SourceOutcome { source, state, reason: None }, &[sample(1), counted]);
            (outcome.state, outcome.reason.is_some())
        };
        let open = (SourceState::Partial, true);
        let settled = (SourceState::Collected, false);

        assert_eq!(judge(SourceState::Collected, costly.clone()), open);
        let cheap = MssqlQueryCompilation { average_duration_us: 499_999.0, ..sample(10) };
        assert_eq!(judge(SourceState::Collected, cheap), settled, "its statement would change nothing");
        for statement in ["SELECT 1", "SELECT 1 OPTION (RECOMPILE)"] {
            let origin = StatementOrigin::Application;
            let known = MssqlQueryCompilation { statement: text(statement), origin, ..costly.clone() };
            assert_eq!(judge(SourceState::Collected, known), settled, "{statement}");
        }
        let unowned = MssqlQueryCompilation { statement: text("SELECT 1"), ..costly.clone() };
        assert_eq!(judge(SourceState::Collected, unowned), open, "nobody knows whose statement it is");
        let of_the_engine = MssqlQueryCompilation { origin: StatementOrigin::EngineInternal, ..costly.clone() };
        assert_eq!(judge(SourceState::Collected, of_the_engine), settled);
        // The read has a gap of its own, which says more than a missing text.
        assert_eq!(judge(SourceState::Partial, costly), (SourceState::Partial, false));
    }
}
