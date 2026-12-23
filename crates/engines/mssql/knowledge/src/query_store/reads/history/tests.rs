use crate::plan_cache::reads::capture::CacheRecipe;
use crate::plan_cache::reads::capture::cached_definitions::CachedDefinitions;
use crate::plan_capture::PlanInputOrigin;
use crate::plan_capture::cache::CacheRow;
use crate::row::{Val, replace};
use crate::session::scripted::FakeRead;
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_protocol::CollectionBudget;

mod census;
mod connected_cache;
mod full_text;
mod hyperscale_log_components;
mod tuning;

#[tokio::test]
async fn records_beyond_the_native_proof_budget_keep_their_statement_and_explicit_incomplete_plan_scope() {
    let recipe = CachedDefinitions;
    let mut reader = FakeRead::new(vec![]);
    let mut layout = recipe.layout(&mut reader, &CollectionBudget::default(), None).await.unwrap().unwrap();
    let rows = (0..=crate::plan_cache::reads::relational_inputs::MAX_BINDINGS)
        .map(|index| {
            replace(
                &crate::plan_cache::reads::cached_definitions::fixture::row(),
                &[("plan_handle", Val::Text(format!("0x{index:016x}01")))],
            )
        })
        .collect::<Vec<_>>();
    recipe.observe_batch(&rows, &mut layout).unwrap();
    let context = crate::plan_capture::fixture::test_read_context("app");
    let origin = || PlanInputOrigin::OriginalCapture { target: &context.target, partition: &context.partition };
    let CacheRow::Definition(first) = recipe.decode(&rows[0], &layout, origin()).unwrap() else { panic!("definition") };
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
