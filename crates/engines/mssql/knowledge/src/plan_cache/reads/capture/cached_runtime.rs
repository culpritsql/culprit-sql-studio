use super::CacheRecipe;
use crate::plan_cache::reads::cached_runtime;
use crate::plan_cache::runtime::CachedStatementContext;
use crate::plan_capture::PlanInputOrigin;
use crate::plan_capture::cache::{CacheRead, CacheRow};
use crate::row::{NativeRow, RowError};
use crate::session::SqlServerSession;
use culprit_model::Result;
use culprit_protocol::CollectionBudget;
pub struct CachedRuntime;
#[async_trait::async_trait]
impl CacheRecipe for CachedRuntime {
    type Layout = cached_runtime::Layout;
    const READ: CacheRead = CacheRead::Runtime;
    async fn layout<R: SqlServerSession>(
        &self,
        reader: &mut R,
        _budget: &CollectionBudget,
        _selected: Option<&CachedStatementContext>,
    ) -> Result<Option<Self::Layout>> {
        cached_runtime::Layout::read(reader).await.map(Some)
    }
    fn query(&self, layout: &Self::Layout) -> String {
        cached_runtime::acquisition_sql(layout)
    }
    fn decode(&self, row: &NativeRow, _: &Self::Layout, _: PlanInputOrigin<'_>) -> Result<CacheRow, RowError> {
        Ok(CacheRow::Runtime(Box::new(cached_runtime::decode(row)?)))
    }
}
