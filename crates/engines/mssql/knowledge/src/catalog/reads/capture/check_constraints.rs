use super::CatalogRecipe;
use crate::catalog::capture::{CatalogRead, CatalogRow};
use crate::catalog::sql::{CatalogWindow, check_constraints};
use crate::reads::WithoutRights;
use crate::row::{NativeRow, RowError};
use crate::session::SqlServerSession;
use culprit_model::Result;
use culprit_model::catalog::MAX_CATALOG_EXPRESSION_BYTES;
use culprit_protocol::CollectionBudget;
pub struct CheckConstraints;
#[async_trait::async_trait]
impl CatalogRecipe for CheckConstraints {
    type Layout = (usize, culprit_model::Engine);
    type Row = CatalogRow;
    const SOURCE: &'static str = CatalogRead::CheckConstraints.source();
    const WITHOUT_RIGHTS: WithoutRights = WithoutRights::ObjectsHidden;
    const LIST: Option<CatalogRead> = Some(CatalogRead::CheckConstraints);
    async fn layout<R: SqlServerSession>(&self, reader: &mut R, budget: &CollectionBudget) -> Result<Self::Layout> {
        Ok((MAX_CATALOG_EXPRESSION_BYTES.min(budget.max_sql_bytes as usize), reader.engine()))
    }
    fn query(&self, (limit, _): &Self::Layout, window: CatalogWindow) -> String {
        check_constraints(*limit, window)
    }
    fn decode(&self, row: &NativeRow, (limit, engine): &Self::Layout) -> Result<CatalogRow, RowError> {
        Ok(CatalogRow::CheckConstraint(Box::new(crate::catalog::check_constraints::MssqlCheckConstraint::decode(
            row,
            *limit,
            engine.grammar(),
        )?)))
    }
}
