use super::streamed::{SnapshotAcquisition, SnapshotRecipe};
use crate::{cached_definitions, read::NativeRead, value::Rec};
use culprit_core::{Result, Source, telemetry::*};
use culprit_mssql_knowledge::dataset::MssqlDataset;
pub(super) struct CachedDefinitions;
pub(super) struct Layout {
    limits: cached_definitions::Limits,
    bindings: crate::relational_inputs::Bindings,
    engine: culprit_model::ResolvedEngine,
}

#[async_trait::async_trait]
impl SnapshotRecipe for CachedDefinitions {
    type Layout = Layout;
    const ACQUISITION: SnapshotAcquisition = SnapshotAcquisition::KnownReadableDatabaseCache;
    const DATASET: SnapshotDataset = SnapshotDataset::Mssql(MssqlDataset::CachedDefinitions);
    const NAME: &'static str = "cached-definitions-state";
    const SOURCE: &'static Source = &crate::sources::PLAN_CACHE;
    fn require_platform(&self, context: &crate::local_source::Context) -> Result<()> {
        if !crate::probe::supports_current_type_schema(context.activity.edition, context.activity.major) {
            return Err(culprit_model::Error::new(
                culprit_model::ErrorCode::Unsupported,
                culprit_model::t!("collection.unsupported"),
            ));
        }
        Ok(())
    }
    async fn layout<R: NativeRead>(&self, reader: &mut R, budget: &CollectionBudget) -> Result<Option<Self::Layout>> {
        Ok(Some(Layout {
            limits: cached_definitions::Limits::from_budget(budget)?,
            bindings: Default::default(),
            engine: reader.engine(),
        }))
    }
    fn query(&self, layout: &Self::Layout) -> String {
        cached_definitions::acquisition_sql(&layout.limits)
    }
    fn decode(&self, row: &Rec, layout: &Self::Layout, source: &CollectionDescription) -> Result<TelemetryRecord> {
        let admitted = layout.bindings.contains(&crate::cached_statements::context_in(row, layout.engine.grammar())?);
        let mut definition = culprit_core::facts::mssql::bind_cached_definition(
            cached_definitions::original(
                row,
                &layout.limits,
                admitted.then(|| culprit_core::facts::mssql::cache_input_origin(source)).flatten(),
                layout.engine,
            )?,
            admitted.then_some(source),
        )?;
        if !admitted {
            definition.estimated_plan.payload =
                DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
            definition.module_parameters = None;
            definition.current_type_schema = None;
            definition.relational_input_proof = None;
        }
        Ok(TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord::new(
            Self::SOURCE.name.into(),
            ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::MssqlCachedDefinition(Box::new(definition)),
            )),
        )?))
    }
    fn complete_record_scope(&self, record: &TelemetryRecord) -> bool {
        matches!(record,TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord {fact:ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::MssqlCachedDefinition(definition))),..}) if definition.context.identity.has_plan_handle() && !matches!(definition.estimated_plan.payload,DefinitionPayload::Unavailable{reason:PayloadUnavailable::NotCollected}))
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

    #[tokio::test]
    async fn records_beyond_the_native_proof_budget_keep_their_statement_and_explicit_incomplete_plan_scope() {
        let recipe = CachedDefinitions;
        let mut reader = FakeRead::new(vec![]);
        let mut layout = recipe.layout(&mut reader, &CollectionBudget::default()).await.unwrap().unwrap();
        let rows = (0..=crate::relational_inputs::MAX_BINDINGS)
            .map(|index| {
                replace(
                    &crate::cached_definitions::tests::row(),
                    &[("plan_handle", Val::Text(format!("0x{index:016x}01")))],
                )
            })
            .collect::<Vec<_>>();
        recipe.observe_batch(&rows, &mut layout).unwrap();
        let source = crate::plan_fixture::test_source(SnapshotDataset::Mssql(MssqlDataset::CachedDefinitions));
        let first = recipe.decode(&rows[0], &layout, &source).unwrap();
        assert!(recipe.complete_record_scope(&first));
        let overflow = recipe.decode(rows.last().unwrap(), &layout, &source).unwrap();
        assert!(!recipe.complete_record_scope(&overflow));
        let TelemetryRecord::ObjectDefinition(record) = overflow else { panic!("definition") };
        let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::MssqlCachedDefinition(definition),
        )) = record.fact
        else {
            panic!("cache definition")
        };
        assert!(definition.statement.payload.is_available());
        assert!(matches!(
            definition.estimated_plan.payload,
            DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }
        ));
        assert!(definition.module_parameters.is_none());
        assert!(reader.calls.is_empty(), "witness admission is local while the native stream is active");
    }
}
