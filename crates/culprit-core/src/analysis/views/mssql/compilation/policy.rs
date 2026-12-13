//! Delegate SQL Server statement recompilation-policy checks to the owner's pure compilation helpers.
use culprit_model::{plan::DefinitionPayload, workload::StatementOrigin};
use culprit_mssql::query_store::compilation::MssqlQueryCompilation;
use culprit_mssql::query_store::compilation::view as owner;

pub(crate) fn repeated_recompile<'a>(native: &'a MssqlQueryCompilation) -> Option<owner::RepeatedRecompile<'a>> {
    owner::repeated_recompile(native)
}

#[cfg(test)]
pub(crate) mod tests;
