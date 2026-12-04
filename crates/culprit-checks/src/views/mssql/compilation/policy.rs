//! An explicit statement policy explains repeated compilation; it does not establish harmful reuse or pressure.
use culprit_core::telemetry::{DefinitionPayload, MssqlQueryCompilation, StatementOrigin};

const MIN_RECORDED_COMPILATIONS: u64 = 2;
const MIN_AVERAGE_COMPILE_MICROSECONDS: f64 = 500_000.0;
const MIN_TOTAL_COMPILE_MILLISECONDS: f64 = 5_000.0;

#[derive(Clone, Copy)]
pub(crate) struct RepeatedRecompile<'a> {
    pub total_milliseconds: f64,
    pub statement: &'a str,
}

pub(crate) fn repeated_recompile<'a>(
    native: &'a MssqlQueryCompilation,
    grammar: &culprit_core::dialect::GrammarProfile,
) -> Option<RepeatedRecompile<'a>> {
    with_statement(native, &native.statement, native.origin, grammar)
}

pub(super) fn with_statement<'a>(
    native: &MssqlQueryCompilation,
    statement: &'a DefinitionPayload,
    origin: StatementOrigin,
    grammar: &culprit_core::dialect::GrammarProfile,
) -> Option<RepeatedRecompile<'a>> {
    let statement = recompile_statement(native, statement, origin, grammar)?;
    let count = native.compilations.parse::<u64>().ok()?;
    let total_milliseconds = native.average_duration_us / 1_000.0 * count as f64;
    has_material_compile_cost(count, native.average_duration_us, total_milliseconds)
        .then_some(RepeatedRecompile { total_milliseconds, statement })
}

pub(super) fn has_material_compile_cost(count: u64, average_microseconds: f64, total_milliseconds: f64) -> bool {
    count >= MIN_RECORDED_COMPILATIONS
        && average_microseconds >= MIN_AVERAGE_COMPILE_MICROSECONDS
        && total_milliseconds.is_finite()
        && total_milliseconds >= MIN_TOTAL_COMPILE_MILLISECONDS
}

pub(super) fn recompile_statement<'a>(
    native: &MssqlQueryCompilation,
    statement: &'a DefinitionPayload,
    origin: StatementOrigin,
    grammar: &culprit_core::dialect::GrammarProfile,
) -> Option<&'a str> {
    if !native.is_valid() || origin != StatementOrigin::Application {
        return None;
    }
    let DefinitionPayload::Available { text, .. } = statement else { return None };
    if culprit_core::sql::single_statement_for_grammar(culprit_core::sql::without_parameter_list(text), grammar)
        .is_err()
        || !culprit_core::sql::has_mssql_recompile_hint(text)
    {
        return None;
    }
    Some(text)
}

#[cfg(test)]
pub(crate) mod tests;
