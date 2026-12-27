use super::*;
use crate::original_projection::test_support::history;
use culprit_model::{
    DatabaseIdentity, EngineId, identity::NativeIdentity, runtime_measurement::NativeDefinitionReference,
};

const ENGINE: EngineId = EngineId::from_static("test-owner");

/// A run of this query with this plan. Together with the runs of its other plans, unless they are counted apart.
fn ran(query: &str, plan: &str, outcome: &str, together: bool) -> NativeMeasurementKey {
    let reference = |id: &str| NativeDefinitionReference { native: NativeIdentity::new(id), definition_id: None };
    let outcome = |id: &str| NativeIdentity::new(id).qualified("outcome", outcome);
    NativeMeasurementKey {
        cohort: together.then(|| outcome("all-plans")),
        native: outcome(plan),
        references: StatementReferences { query: Some(reference(query)), plan: Some(reference(plan)) },
    }
}

/// The ID in the analysis of the hour, and the one for all hours.
fn ids(hour: u32, key: NativeMeasurementKey) -> (String, LastingQueryId) {
    let target = CollectionTarget::Database(DatabaseIdentity::server(ENGINE, "orders", "db.example", 1000, None));
    let (history, population) = (history(hour), CollectedQueryPopulation::Unpartitioned);
    let source =
        QuerySource { target: &target, partition: &SourcePartition::Target, name: "history", history: &history };
    let query_id = source.group_key(&key, &population).unwrap();
    let references = key.references.clone();
    let input = CollectedQueryInput { query_id: query_id.clone(), references, measurements: vec![key] };
    let lasting = source.lasting_ids(&population, &[input]).unwrap();
    assert_eq!(lasting.len(), 1);
    (query_id.clone(), lasting[&query_id].clone())
}

#[test]
fn a_query_has_an_id_of_each_hour_and_one_that_lasts() {
    let (first, lasting) = ids(4, ran("17", "8", "ended", true));
    let (second, still) = ids(5, ran("17", "8", "ended", true));
    assert_ne!(first, second);
    assert_eq!(lasting, still);
    assert_eq!(ids(5, ran("17", "47", "ended", true)).1, lasting, "with another plan");
    assert_ne!(ids(5, ran("18", "8", "ended", true)).1, lasting);
    assert_ne!(ids(5, ran("17", "8", "failed", true)).1, lasting, "runs that failed say nothing about the others");
}

#[test]
fn plans_that_are_counted_apart_are_never_compared() {
    let of = |plan| ids(4, ran("17", plan, "ended", false)).1;
    assert_eq!(of("8"), ids(5, ran("17", "8", "ended", false)).1);
    assert_ne!(of("8"), of("47"));
}
