use super::streamed::catalog::CatalogRecipe;
use crate::{check_constraints, read::NativeRead, value::Rec};
use culprit_model::Result;
use culprit_model::catalog::MAX_CATALOG_EXPRESSION_BYTES;
use culprit_mssql_knowledge::catalog::capture::{CatalogRead, CatalogRow};
use culprit_protocol::CollectionBudget;
pub(super) struct CheckConstraints;
#[async_trait::async_trait]
impl CatalogRecipe for CheckConstraints {
    type Layout = (usize, culprit_model::ResolvedEngine);
    const READ: CatalogRead = CatalogRead::CheckConstraints;
    async fn layout<R: NativeRead>(&self, reader: &mut R, budget: &CollectionBudget) -> Result<Self::Layout> {
        Ok((MAX_CATALOG_EXPRESSION_BYTES.min(budget.max_sql_bytes as usize), reader.engine()))
    }
    fn query(&self, (limit, _): &Self::Layout) -> String {
        check_constraints::select_sql(*limit)
    }
    fn decode(&self, row: &Rec, (limit, engine): &Self::Layout) -> Result<CatalogRow> {
        Ok(CatalogRow::CheckConstraint(Box::new(
            culprit_mssql_knowledge::catalog::check_constraints::MssqlCheckConstraint::decode(
                row,
                *limit,
                engine.grammar(),
            )?,
        )))
    }
}
