use super::streamed::cache::CacheRecipe;
use crate::{cached_runtime, read::NativeRead, value::Rec};
use culprit_model::Result;
use culprit_mssql_knowledge::{
    plan_cache::runtime::CachedStatementContext,
    plan_capture::{
        PlanInputOrigin,
        cache::{CacheRead, CacheRow},
    },
};
use culprit_protocol::CollectionBudget;
pub(super) struct CachedRuntime;
#[async_trait::async_trait]
impl CacheRecipe for CachedRuntime {
    type Layout = cached_runtime::Layout;
    const READ: CacheRead = CacheRead::Runtime;
    async fn layout<R: NativeRead>(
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
    fn decode(&self, row: &Rec, _: &Self::Layout, _: PlanInputOrigin<'_>) -> Result<CacheRow> {
        Ok(CacheRow::Runtime(Box::new(cached_runtime::decode(row)?)))
    }
}
