//! Delegate SQL Server statement recompilation-policy checks to the owner's pure compilation helpers.
use crate::telemetry::{DefinitionPayload, MssqlQueryCompilation, StatementOrigin};
use culprit_mssql::query_store::compilation::view as owner;

pub(crate) fn repeated_recompile<'a>(
    native: &'a MssqlQueryCompilation,
    grammar: &crate::dialect::GrammarProfile,
) -> Option<owner::RepeatedRecompile<'a>> {
    owner::repeated_recompile(native, grammar, crate::sql::has_mssql_recompile_hint)
}

#[cfg(test)]
pub(crate) mod tests;
