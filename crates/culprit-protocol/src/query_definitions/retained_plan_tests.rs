use super::{NativeRetainedPlan, PlanDefinition};
use culprit_model::{
    MeasurementScope, NativeIdentity, NativePlanIdentity, NativeQueryIdentity,
    native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
    plan::{DefinitionPayload, PayloadUnavailable, digest},
};

fn retained() -> NativeRetainedPlan {
    let id = digest(b"independent-plan-definition");
    let scope = MeasurementScope::Database;
    NativeRetainedPlan {
        definition: PlanDefinition {
            id: id.clone(),
            identity: NativePlanIdentity {
                plan_id: "2".into(),
                query: NativeQueryIdentity { query_id: "1".into(), qualifiers: Default::default() },
                qualifiers: Default::default(),
            },
            query_definition_id: None,
            engine_version: None,
            native_properties: Default::default(),
            source_text_bytes: None,
            plan: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        },
        counters: NativeCounterSet {
            identity: NativeIdentity::new(id),
            scope,
            counters: vec![NativeCounterSample::gauge("uses", 3, CounterUnit::Count, scope, "plan-cache", "uses")],
            properties: Default::default(),
            ratios: vec![],
            ratio_gaps: vec![],
        },
        first_used: None,
        last_used: None,
    }
}

#[test]
fn retained_counters_name_the_plan_even_without_its_text_or_a_query_definition() {
    let mut plan = retained();
    assert!(plan.is_valid());
    let saved = serde_json::to_value(&plan).unwrap();
    assert_eq!(saved["counters"]["identity"]["id"], saved["definition"]["id"]);
    assert_eq!(serde_json::from_value::<NativeRetainedPlan>(saved).unwrap(), plan);
    plan.counters.identity.id = digest(b"unrelated-plan");
    assert!(plan.counters.is_valid());
    assert!(!plan.is_valid());
}

#[test]
fn one_sided_cache_times_remain_optional_and_two_sides_must_be_ordered_instants() {
    let mut plan = retained();
    plan.first_used = Some("2026-02-01T04:05:06.010Z".into());
    assert!(plan.is_valid());
    plan.last_used = Some("2026-02-01T04:05:06.009Z".into());
    assert!(!plan.is_valid());
    plan.last_used = plan.first_used.take();
    assert!(plan.is_valid());
    plan.first_used = plan.last_used.clone();
    assert!(plan.is_valid());
    plan.first_used = None;
    plan.last_used = Some("malformed".into());
    assert!(!plan.is_valid());
}
