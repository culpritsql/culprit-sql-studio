use super::streamed::{cache::CacheRecipe, limit_parameter};
use crate::{
    read::{NativeRead, Parameter},
    retained_definitions,
    value::Rec,
};
use culprit_model::{
    Result,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_mssql_knowledge::{
    plan_cache::runtime::CachedStatementContext,
    plan_capture::{
        PlanInputOrigin,
        cache::{CacheRead, CacheRow},
    },
};
use culprit_protocol::CollectionBudget;
use culprit_protocol::CollectionStop;
pub(super) struct RetainedPlans;
const MAX_RETAINED_STATEMENTS: u32 = 64;
// A boxed/MI read uses three initial and three final authority projections, versus two and one on Azure SQL.
// Layout, two admission checks, one payload stream and binding check complete twelve reader calls.
// The same caller total also reserves the owned session SET; stricter callers cannot spend that slot twice.
const MAX_SOURCE_QUERIES: u32 = 13;
const MAX_STATEMENT_MS: u32 = 1_000;
const MAX_SOURCE_MS: u32 = 5_000;
const MAX_PAGE_BYTES: u32 = 4 * 1024 * 1024;
const MAX_TOTAL_BYTES: u32 = 64 * 1024 * 1024;
const MAX_PLAN_BYTES: u32 = 2 * 1024 * 1024;

/// Provider ceilings are admission limits, not measured native cost or permission to run automatically.
pub fn require_retained_cache_budget(budget: &CollectionBudget) -> culprit_model::Result<()> {
    if bounded_budget(budget) != *budget {
        return Err(culprit_mssql_knowledge::row::invalid_data());
    }
    Ok(())
}

pub(super) fn bounded_budget(caller: &CollectionBudget) -> CollectionBudget {
    caller.intersection(&CollectionBudget {
        page_rows: MAX_RETAINED_STATEMENTS,
        max_snapshot_rows: MAX_RETAINED_STATEMENTS,
        max_queries: MAX_SOURCE_QUERIES,
        statement_timeout_ms: MAX_STATEMENT_MS,
        total_timeout_ms: MAX_SOURCE_MS,
        page_bytes: MAX_PAGE_BYTES,
        total_bytes: MAX_TOTAL_BYTES,
        max_plan_bytes: MAX_PLAN_BYTES,
        max_sql_bytes: crate::actual::retained::MAX_STATEMENT_BYTES as u32,
        ..CollectionBudget::upper_limits()
    })
}
pub(super) struct Layout {
    native: retained_definitions::Layout,
    bindings: crate::relational_inputs::Bindings,
    selection: Option<CachedStatementContext>,
    engine: culprit_model::ResolvedEngine,
}
#[async_trait::async_trait]
impl CacheRecipe for RetainedPlans {
    type Layout = Layout;
    const READ: CacheRead = CacheRead::RetainedPlans;
    async fn layout<R: NativeRead>(
        &self,
        reader: &mut R,
        budget: &CollectionBudget,
        selected: Option<&CachedStatementContext>,
    ) -> Result<Option<Self::Layout>> {
        Ok(retained_definitions::layout(reader, budget).await?.map(|native| Layout {
            native,
            bindings: Default::default(),
            selection: selected.cloned(),
            engine: reader.engine(),
        }))
    }
    fn query(&self, layout: &Self::Layout) -> String {
        retained_definitions::acquisition_sql_for(&layout.native, layout.selection.is_some())
    }
    fn parameters(&self, layout: &Self::Layout, limit: usize) -> Result<Vec<Parameter>> {
        let mut parameters = limit_parameter(limit);
        if let Some(context) = &layout.selection {
            parameters.extend([
                Parameter::Text(context.identity.plan_handle.clone()),
                Parameter::Text(context.identity.sql_handle.clone()),
                Parameter::Integer(context.identity.statement_start_bytes.into()),
                Parameter::Integer(context.identity.statement_end_bytes.into()),
            ]);
        }
        Ok(parameters)
    }
    fn decode(&self, row: &Rec, layout: &Self::Layout, origin: PlanInputOrigin<'_>) -> Result<CacheRow> {
        let context = crate::cached_statements::context_in(row, layout.engine.grammar())?;
        if layout.selection.as_ref().is_some_and(|selected| !selected.matches_locator(&context)) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let admitted = layout.bindings.contains(&context);
        let mut read = retained_definitions::original(row, &layout.native, admitted.then_some(origin), layout.engine)?;
        if !admitted {
            read.definition.batch_plan.payload =
                DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
            read.definition.module_parameters = None;
            read.definition.current_type_schema = None;
        }
        Ok(CacheRow::Retained(Box::new(read)))
    }
    fn observe_batch(&self, rows: &[Rec], layout: &mut Self::Layout) -> Result<()> {
        layout.bindings.observe(rows)
    }
    async fn recheck<R: NativeRead>(&self, reader: &mut R, layout: &Self::Layout) -> Result<()> {
        layout.bindings.require_verified(reader).await
    }
}
