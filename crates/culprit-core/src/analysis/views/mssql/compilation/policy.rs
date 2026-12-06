//! Delegate SQL Server statement recompilation-policy checks to the owner's pure compilation helpers.
use crate::telemetry::{DefinitionPayload, MssqlQueryCompilation, StatementOrigin};
use culprit_mssql::query_store::compilation::view as owner;

pub(crate) use owner::RepeatedRecompile;

pub(crate) fn repeated_recompile<'a>(
    native: &'a MssqlQueryCompilation,
    grammar: &crate::dialect::GrammarProfile,
) -> Option<RepeatedRecompile<'a>> {
    owner::repeated_recompile(native, grammar, crate::sql::has_mssql_recompile_hint)
}

pub(super) fn with_statement<'a>(
    native: &'a MssqlQueryCompilation,
    statement: &'a DefinitionPayload,
    origin: StatementOrigin,
    grammar: &crate::dialect::GrammarProfile,
) -> Option<RepeatedRecompile<'a>> {
    owner::repeated_recompile_with_statement(native, statement, origin, grammar, crate::sql::has_mssql_recompile_hint)
}

#[cfg(test)]
pub(crate) mod tests;
