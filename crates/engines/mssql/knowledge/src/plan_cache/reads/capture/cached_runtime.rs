use super::CacheRecipe;
use crate::plan_cache::reads::cached_runtime;
use crate::plan_cache::runtime::CachedStatementIdentity;
use crate::plan_capture::PlanInputOrigin;
use crate::plan_capture::cache::{CacheRead, CacheRow, CacheSelection};
use crate::row::{NativeRow, RowError};
use crate::session::SqlServerSession;
use culprit_model::Result;
use culprit_protocol::CollectionBudget;
pub struct CachedRuntime;
#[async_trait::async_trait]
impl CacheRecipe for CachedRuntime {
    type Layout = cached_runtime::Layout;
    type Row = CacheRow;
    const SOURCE: &'static str = CacheRead::Runtime.source();
    async fn layout<R: SqlServerSession>(
        &self,
        reader: &mut R,
        _budget: &CollectionBudget,
        _selected: Option<&CacheSelection>,
    ) -> Result<Option<Self::Layout>> {
        cached_runtime::Layout::read(reader).await.map(Some)
    }
    fn query(&self, layout: &Self::Layout) -> String {
        cached_runtime::acquisition_sql(layout)
    }
    fn decode(&self, row: &NativeRow, _: &Self::Layout, _: PlanInputOrigin<'_>) -> Result<CacheRow, RowError> {
        Ok(CacheRow::Runtime(Box::new(cached_runtime::decode(row)?)))
    }
    fn records_role() -> bool {
        CacheRead::Runtime.records_role()
    }
    fn counted_statement(row: &mut CacheRow) -> Option<&mut CachedStatementIdentity> {
        row.counted_statement()
    }
}
