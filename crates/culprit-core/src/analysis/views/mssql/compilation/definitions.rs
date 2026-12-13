//! Bind authenticated Query Store definition receipts to compilation observations.
use super::{BoundStatement, MssqlQueryCompilation, QueryStoreDefinitionEvidence, Result, owner};
use crate::analysis::views::query_store_definitions::{
    QueryStoreDefinitionBinding, QueryStoreDefinitions, QueryStoreStatementScope,
};
use culprit_mssql_portable::reports::compilation::QueryStoreDefinitionRead;
use culprit_protocol::NativeReadContext;

pub(super) struct Definitions<'a> {
    index: QueryStoreDefinitions<'a>,
}

impl<'a> Definitions<'a> {
    pub(super) fn new(context: Option<&NativeReadContext>, input: QueryStoreDefinitionEvidence<'a>) -> Result<Self> {
        Ok(Self { index: QueryStoreDefinitions::new(QueryStoreStatementScope::NativeRead(context), input)? })
    }

    pub(super) fn report(&self) -> QueryStoreDefinitionRead {
        self.index.report()
    }

    pub(super) fn bind(&self, native: &'a MssqlQueryCompilation) -> Result<BoundStatement<'a>> {
        let binding = self.index.resolve(Some(&native.identity), None)?;
        let QueryStoreDefinitionBinding::Matched(row) = binding else {
            return Ok(BoundStatement::Unmatched(binding.state()));
        };
        let definition = row.definition;
        owner::validate_bound_definition(native, &definition.sql, definition.origin)?;
        Ok(BoundStatement::Matched {
            sql: &definition.sql,
            origin: definition.origin,
            monitoring_template_id: definition.monitoring_template_id.as_deref(),
            reference: &row.reference,
        })
    }
}

#[cfg(test)]
mod tests;
