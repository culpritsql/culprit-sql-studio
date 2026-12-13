use crate::query_store::compilation::MssqlQueryCompilation;
use crate::query_store::reads::costs;
use crate::query_store::reads::reader::ids_parameter;
use crate::row::NativeRow;
use crate::sql_parameter::SqlParameter;
use culprit_model::Result;
use culprit_protocol::{CollectionBudget, CollectionStop};

pub fn bounded_budget(caller: &CollectionBudget) -> CollectionBudget {
    caller.intersection(&CollectionBudget {
        page_rows: 64,
        max_snapshot_rows: 256,
        max_queries: 16,
        page_bytes: 512 * 1024,
        total_bytes: 4 * 1024 * 1024,
        statement_timeout_ms: 1_000,
        total_timeout_ms: 5_000,
        ..CollectionBudget::upper_limits()
    })
}
pub struct CompilationLayout {
    query_id: Option<String>,
}
impl CompilationLayout {
    pub fn new(query_id: Option<&str>) -> Result<Self> {
        let query_id = query_id.map(str::to_owned);
        if let Some(id) = &query_id {
            ids_parameter(std::slice::from_ref(id))?;
        }
        Ok(Self { query_id })
    }
    pub fn statement(&self, limit: usize) -> Result<(String, Vec<SqlParameter>)> {
        match &self.query_id {
            Some(id) => Ok((costs::compilation_sql(), vec![ids_parameter(std::slice::from_ref(id))?])),
            None => Ok((costs::compilation_snapshot_sql(), crate::sql_parameter::limit_parameter(limit)?)),
        }
    }
    pub fn decode(&self, row: &NativeRow) -> Result<MssqlQueryCompilation> {
        let compilation = crate::query_store::compilation::Compilation::decode(row)?;
        if self.query_id.as_ref().is_some_and(|id| id != &compilation.identity.query_id) {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(compilation.observation())
    }
}
