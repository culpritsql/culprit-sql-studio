use super::{CacheAuthority, CacheRecipe};
use crate::plan_cache::reads::grants::{Layout, decode, select_sql};
use crate::plan_cache::runtime::CachedStatementContext;
use crate::plan_capture::PlanInputOrigin;
use crate::plan_capture::cache::{CacheRead, CacheRow};
use crate::row::{NativeRow, RowError};
use crate::session::SqlServerSession;
use culprit_model::Result;
use culprit_protocol::CollectionBudget;

pub struct Grants;
#[async_trait::async_trait]
impl CacheRecipe for Grants {
    type Layout = Layout;
    const READ: CacheRead = CacheRead::StatementGrants;
    const AUTHORITY: CacheAuthority = CacheAuthority::AzurePrimary;
    async fn layout<R: SqlServerSession>(
        &self,
        reader: &mut R,
        _: &CollectionBudget,
        _: Option<&CachedStatementContext>,
    ) -> Result<Option<Layout>> {
        Layout::read(reader).await
    }
    fn query(&self, layout: &Layout) -> String {
        select_sql(layout, 0)
    }
    fn decode(&self, row: &NativeRow, layout: &Layout, _: PlanInputOrigin<'_>) -> Result<CacheRow, RowError> {
        Ok(CacheRow::StatementGrants(Box::new(decode(row, layout)?)))
    }
}
