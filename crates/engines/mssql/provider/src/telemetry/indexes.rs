use super::streamed::catalog::CatalogRecipe;
use crate::{indexes, read::NativeRead, value::Rec};
use culprit_model::Result;
use culprit_model::catalog::MAX_CATALOG_EXPRESSION_BYTES;
use culprit_mssql_knowledge::catalog::capture::{CatalogRead, CatalogRow};
use culprit_protocol::CollectionBudget;
pub(super) struct Indexes;
#[async_trait::async_trait]
impl CatalogRecipe for Indexes {
    type Layout = (indexes::Layout, culprit_model::ResolvedEngine);
    const READ: CatalogRead = CatalogRead::Indexes;
    async fn layout<R: NativeRead>(&self, reader: &mut R, budget: &CollectionBudget) -> Result<Self::Layout> {
        Ok((
            indexes::Layout {
                with_dmvs: true,
                expression_limit: MAX_CATALOG_EXPRESSION_BYTES.min(budget.max_sql_bytes as usize),
            },
            reader.engine(),
        ))
    }
    fn query(&self, (layout, _): &Self::Layout) -> String {
        indexes::select_sql(layout)
    }
    fn decode(&self, row: &Rec, (layout, engine): &Self::Layout) -> Result<CatalogRow> {
        Ok(CatalogRow::Index(Box::new(indexes::decode_in(row, layout, engine.grammar())?.snapshot)))
    }
}
