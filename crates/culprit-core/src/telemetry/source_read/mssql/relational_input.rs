//! One adverse request may ask about its independently observed current cached plan. The retained plan
//! never becomes that request's execution, runtime values or a harmful-reuse verdict. The same goes for the plans of
//! the statements that an incident names.

use super::MssqlPrerequisite;
use crate::telemetry::source_read::VerifiedRead;
use culprit_model::Result;
use culprit_mssql::plan_cache::definitions::{MssqlCachedDefinition, scope};
use culprit_mssql::source_read::relational_input::RelationalInputAnswer;
use culprit_mssql::source_read::statement_definitions::StatementDefinitionsAnswer;
use culprit_protocol::own_followups::AnswerFact;

pub(super) fn definitions<'a>(
    read: &VerifiedRead<'a>,
) -> impl Iterator<Item = Result<AnswerFact<'a, MssqlCachedDefinition>>> {
    let source = read.rows.source();
    read.facts(move |fact| scope::cached_definition(fact, source))
}

pub(super) fn statement_definitions(
    read: VerifiedRead<'_>,
    proof: &MssqlPrerequisite,
) -> Result<StatementDefinitionsAnswer> {
    let definitions = definitions(&read).collect::<Vec<_>>();
    StatementDefinitionsAnswer::from_definitions(read.receipts, proof, definitions)
}

pub(super) fn relational_input(read: VerifiedRead<'_>, proof: &MssqlPrerequisite) -> Result<RelationalInputAnswer> {
    let source = read.rows.source();
    let selected = read.optional_fact(|fact| scope::retained_plan(fact, source))?;
    RelationalInputAnswer::from_retained(read.receipts, proof, selected)
}

#[cfg(test)]
mod tests;
