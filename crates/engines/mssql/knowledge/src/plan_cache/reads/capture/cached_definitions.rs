use super::CacheRecipe;
use crate::plan_cache::reads::cached_definitions;
use crate::plan_cache::runtime::CachedStatementContext;
use crate::plan_capture::PlanInputOrigin;
use crate::plan_capture::cache::{CacheRead, CacheRow};
use crate::row::{NativeRow, RowError};
use crate::session::SqlServerSession;
use culprit_model::Result;
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_protocol::CollectionBudget;
pub struct CachedDefinitions;
pub struct Layout {
    limits: cached_definitions::Limits,
    bindings: crate::plan_cache::reads::relational_inputs::Bindings,
    engine: culprit_model::Engine,
}

#[async_trait::async_trait]
impl CacheRecipe for CachedDefinitions {
    type Layout = Layout;
    const READ: CacheRead = CacheRead::Definitions;
    fn require_platform(&self, context: &crate::local_source::Context) -> Result<()> {
        if !crate::platform::supports_current_type_schema(context.activity.edition, context.activity.major) {
            return Err(culprit_model::Error::new(
                culprit_model::ErrorCode::Unsupported,
                culprit_model::t!("collection.unsupported"),
            ));
        }
        Ok(())
    }
    async fn layout<R: SqlServerSession>(
        &self,
        reader: &mut R,
        budget: &CollectionBudget,
        _selected: Option<&CachedStatementContext>,
    ) -> Result<Option<Self::Layout>> {
        Ok(Some(Layout {
            limits: cached_definitions::Limits::from_budget(budget)?,
            bindings: Default::default(),
            engine: reader.engine(),
        }))
    }
    fn query(&self, layout: &Self::Layout) -> String {
        cached_definitions::acquisition_sql(&layout.limits)
    }
    fn decode(
        &self,
        row: &NativeRow,
        layout: &Self::Layout,
        origin: PlanInputOrigin<'_>,
    ) -> Result<CacheRow, RowError> {
        let admitted = layout
            .bindings
            .contains(&crate::plan_cache::reads::cached_statements::context_in(row, layout.engine.grammar())?);
        let mut read = cached_definitions::original(row, &layout.limits, admitted.then_some(origin), layout.engine)?;
        if !admitted {
            read.definition.estimated_plan.payload =
                DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
            read.definition.module_parameters = None;
            read.definition.current_type_schema = None;
        }
        Ok(CacheRow::Definition(Box::new(read)))
    }
    fn observe_batch(&self, rows: &[NativeRow], layout: &mut Self::Layout) -> Result<()> {
        layout.bindings.observe(rows)
    }
    async fn recheck<R: SqlServerSession>(&self, reader: &mut R, layout: &Self::Layout) -> Result<()> {
        layout.bindings.require_verified(reader).await
    }
}
