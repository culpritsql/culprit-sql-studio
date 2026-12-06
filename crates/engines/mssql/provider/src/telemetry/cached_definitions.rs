use super::streamed::cache::CacheRecipe;
use crate::{cached_definitions, read::NativeRead, value::Rec};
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
pub(super) struct CachedDefinitions;
pub(super) struct Layout {
    limits: cached_definitions::Limits,
    bindings: crate::relational_inputs::Bindings,
    engine: culprit_model::ResolvedEngine,
}

#[async_trait::async_trait]
impl CacheRecipe for CachedDefinitions {
    type Layout = Layout;
    const READ: CacheRead = CacheRead::Definitions;
    fn require_platform(&self, context: &crate::local_source::Context) -> Result<()> {
        if !crate::probe::supports_current_type_schema(context.activity.edition, context.activity.major) {
            return Err(culprit_model::Error::new(
                culprit_model::ErrorCode::Unsupported,
                culprit_model::t!("collection.unsupported"),
            ));
        }
        Ok(())
    }
    async fn layout<R: NativeRead>(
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
    fn decode(&self, row: &Rec, layout: &Self::Layout, origin: PlanInputOrigin<'_>) -> Result<CacheRow> {
        let admitted = layout.bindings.contains(&crate::cached_statements::context_in(row, layout.engine.grammar())?);
        let mut read = cached_definitions::original(row, &layout.limits, admitted.then_some(origin), layout.engine)?;
        if !admitted {
            if !read.definition.is_valid() {
                return Err(crate::read::invalid_data());
            }
            read.definition.estimated_plan.payload =
                DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
            read.definition.module_parameters = None;
            read.definition.current_type_schema = None;
        }
        Ok(CacheRow::Definition(Box::new(read)))
    }
    fn observe_batch(&self, rows: &[Rec], layout: &mut Self::Layout) -> Result<()> {
        layout.bindings.observe(rows)
    }
    async fn recheck<R: NativeRead>(&self, reader: &mut R, layout: &Self::Layout) -> Result<()> {
        layout.bindings.require_verified(reader).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        resources::test_support::{FakeRead, replace},
        value::Val,
    };
    use culprit_core::facts::mssql::{cache_dataset, cache_input_origin};

    #[tokio::test]
    async fn records_beyond_the_native_proof_budget_keep_their_statement_and_explicit_incomplete_plan_scope() {
        let recipe = CachedDefinitions;
        let mut reader = FakeRead::new(vec![]);
        let mut layout = recipe.layout(&mut reader, &CollectionBudget::default(), None).await.unwrap().unwrap();
        let rows = (0..=crate::relational_inputs::MAX_BINDINGS)
            .map(|index| {
                replace(
                    &crate::cached_definitions::tests::row(),
                    &[("plan_handle", Val::Text(format!("0x{index:016x}01")))],
                )
            })
            .collect::<Vec<_>>();
        recipe.observe_batch(&rows, &mut layout).unwrap();
        let source = crate::plan_fixture::test_source(cache_dataset(CachedDefinitions::READ));
        let origin = || cache_input_origin(&source).unwrap();
        let CacheRow::Definition(first) = recipe.decode(&rows[0], &layout, origin()).unwrap() else {
            panic!("definition")
        };
        assert!(!matches!(
            first.definition.estimated_plan.payload,
            DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }
        ));
        let CacheRow::Definition(overflow) = recipe.decode(rows.last().unwrap(), &layout, origin()).unwrap() else {
            panic!("definition")
        };
        let definition = overflow.definition;
        assert!(definition.statement.payload.is_available());
        assert!(matches!(
            definition.estimated_plan.payload,
            DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }
        ));
        assert!(definition.module_parameters.is_none());
        assert!(reader.calls.is_empty(), "witness admission is local while the native stream is active");
    }
}
