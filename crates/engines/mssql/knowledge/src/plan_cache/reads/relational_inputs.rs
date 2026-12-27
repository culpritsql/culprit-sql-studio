//! Original SQL-handle module declarations and an independent native plan-to-SQL-token check. Plan handles alone
//! can be reused after ALTER/eviction; neither a plan handle nor identical statement text proves incarnation.

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
pub mod sql;
pub mod type_schema;
use crate::plan_cache::definitions::MssqlModuleParameters;
use crate::plan_cache::runtime::CachedStatementContext;
use crate::row::{NativeRow, invalid_data, optional_signed_integer, optional_text, text};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::{Counter, Result};
use culprit_mssql_portable::{
    Handle, plan::sql::mssql_procedure_table_parameters, reports::statements::StatementProof,
};
use culprit_protocol::CollectionStop;
use std::collections::{BTreeMap, BTreeSet};

/// A bounded profile, not a claim that a returned-row limit alone bounds native work. Matches the default snapshot
/// row ceiling; higher requested captures keep unadmitted plan/type enrichment explicitly unavailable.
pub const MAX_BINDINGS: usize = 500;

pub fn binding_check_sql() -> &'static str {
    sql::VERIFY
}

/// Native text is already selected from qs.sql_handle by both existing payload readers. Reuse its bounded prefix,
/// source length and module identifiers; never read today's sys.parameters or serialize the SQL header/defaults.
pub fn module_columns(text_alias: &str) -> String {
    format!(
        "{text_alias}.dbid AS module_database_id,{text_alias}.objectid AS module_object_id,{text_alias}.number AS module_number"
    )
}

pub fn parameters(row: &NativeRow, context: &CachedStatementContext) -> Result<Option<MssqlModuleParameters>> {
    if crate::row::optional_boolean(row, "encrypted")? != Some(false) {
        return Ok(None);
    }
    let (Some(database), Some(object), Some(number), Some(prefix)) = (
        optional_signed_integer(row, "module_database_id")?,
        optional_signed_integer(row, "module_object_id")?,
        optional_signed_integer(row, "module_number")?,
        optional_text(row, "text_prefix")?,
    ) else {
        return Ok(None);
    };
    if database != i64::from(context.database_id) || object <= 0 || number != 1 {
        return Ok(None);
    }
    if prefix.chars().count() > crate::statement_origin::PROVENANCE_PREFIX_CHARACTERS {
        return Err(invalid_data());
    }
    let Some(source_bytes) = context.source_text_bytes.map(Counter::get) else {
        return Ok(None);
    };
    let prefix_bytes = prefix.encode_utf16().count() as u64 * 2;
    if prefix_bytes > source_bytes || context.source_text_complete && prefix_bytes != source_bytes {
        return Err(invalid_data());
    }
    let Some(table_parameters) = mssql_procedure_table_parameters(&prefix) else { return Ok(None) };
    let value = MssqlModuleParameters {
        database_id: crate::row::narrow(database)?,
        object_id: crate::row::narrow(object)?,
        module_number: 1,
        sql_handle: context.identity.sql_handle.clone(),
        table_parameters,
    };
    Ok(value.is_valid_for(context).then_some(value))
}

#[derive(Default)]
pub struct Bindings {
    /// The plan and its text.
    pairs: BTreeMap<Handle, Handle>,
    admitted: BTreeSet<StatementProof>,
}
impl Bindings {
    pub fn observe(&mut self, rows: &[NativeRow]) -> Result<()> {
        for row in rows {
            self.admit(&crate::plan_cache::reads::cached_statements::context(row)?)?;
        }
        Ok(())
    }
    pub fn admit(&mut self, context: &CachedStatementContext) -> Result<bool> {
        if !context.is_valid() || !context.identity.has_plan_handle() || !context.identity.has_sql_handle() {
            return Ok(false);
        }
        let plan = context.identity.plan_handle.canonical();
        let sql = context.identity.sql_handle.canonical();
        let key = context.identity.proof()?;
        if let Some(previous) = self.pairs.get(&plan)
            && previous != &sql
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        if self.admitted.contains(&key) {
            return Ok(true);
        }
        if self.admitted.len() >= MAX_BINDINGS {
            return Ok(false);
        }
        self.pairs.insert(plan, sql);
        self.admitted.insert(key);
        Ok(true)
    }
    pub fn contains(&self, context: &CachedStatementContext) -> bool {
        context.identity.proof().is_ok_and(|key| self.admitted.contains(&key))
    }
    pub async fn verify<R: SqlServerSession>(&self, reader: &mut R) -> Result<VerifiedBindings> {
        if self.pairs.is_empty() {
            return Ok(VerifiedBindings::default());
        }
        let rows = reader
            .query(sql::VERIFY, vec![self.parameter()?], self.pairs.len() + 1)
            .await
            .map_err(ReadError::into_error)?;
        self.accept(rows)
    }
    pub fn parameter(&self) -> Result<SqlParameter> {
        let mut selectors = String::from("<plans>");
        for plan in self.pairs.keys() {
            let plan = plan.for_the_server().ok_or_else(invalid_data)?;
            selectors.push_str(&format!("<plan handle=\"{plan}\"/>"));
        }
        selectors.push_str("</plans>");
        Ok(SqlParameter::Text(selectors))
    }
    fn accept(&self, rows: Vec<NativeRow>) -> Result<VerifiedBindings> {
        if rows.len() > self.pairs.len() {
            return Err(CollectionStop::RowLimit.error());
        }
        let mut seen = BTreeSet::new();
        let mut verified = VerifiedBindings::default();
        for row in rows {
            let plan = Handle::from(text(&row, "plan_handle")?).canonical();
            let Some(expected) = self.pairs.get(&plan) else { return Err(invalid_data()) };
            if !seen.insert(plan.clone()) {
                return Err(invalid_data());
            }
            if optional_text(&row, "sql_handle")?.is_some_and(|sql| expected.is_same(&sql.into())) {
                verified.pairs.insert(plan, expected.clone());
            }
        }
        if seen.len() != self.pairs.len() {
            return Err(invalid_data());
        }
        Ok(verified)
    }
    pub fn all_verified(&self, verified: &VerifiedBindings) -> bool {
        self.pairs == verified.pairs
    }
    pub async fn require_verified<R: SqlServerSession>(&self, reader: &mut R) -> Result<()> {
        let verified = self.verify(reader).await?;
        if !self.all_verified(&verified) {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct VerifiedBindings {
    pairs: BTreeMap<Handle, Handle>,
}
impl VerifiedBindings {
    pub fn contains(&self, context: &CachedStatementContext) -> bool {
        self.pairs
            .get(&context.identity.plan_handle.canonical())
            .is_some_and(|sql| sql.is_same(&context.identity.sql_handle))
    }
}

#[cfg(test)]
mod tests;
