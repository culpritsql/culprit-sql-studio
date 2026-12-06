use super::streamed::cache::{CacheAuthority, CacheRecipe};
use crate::{
    grants::{Layout, decode, select_sql},
    read::NativeRead,
    value::Rec,
};
use culprit_model::Result;
use culprit_mssql_knowledge::{
    plan_cache::runtime::CachedStatementContext,
    plan_capture::{
        PlanInputOrigin,
        cache::{CacheRead, CacheRow},
    },
};
use culprit_protocol::CollectionBudget;

pub(super) struct Grants;
#[async_trait::async_trait]
impl CacheRecipe for Grants {
    type Layout = Layout;
    const READ: CacheRead = CacheRead::StatementGrants;
    const AUTHORITY: CacheAuthority = CacheAuthority::AzurePrimary;
    async fn layout<R: NativeRead>(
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
    fn decode(&self, row: &Rec, layout: &Layout, _: PlanInputOrigin<'_>) -> Result<CacheRow> {
        Ok(CacheRow::StatementGrants(Box::new(decode(row, layout)?)))
    }
}
