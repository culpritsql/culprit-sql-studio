use super::*;
use serde_json::json;

#[test]
fn round_trip_preserves_unknown_population_and_cannot_invent_membership_at_completion() {
    let wire = json!({
        "interval": { "native_id": "period-4", "from": "2026-01-08T03:04:05Z", "until": "2026-01-08T04:04:05Z" },
        "population_binding": { "kind": "unknown" },
        "waits": null,
        "dimensions": { "segment": ["a", "b"] },
        "native_properties": { "sample": "all" }
    });
    let history: QueryHistoryDescription = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(serde_json::to_value(&history).unwrap(), wire);
    assert_eq!(history.execution_population(&BTreeMap::new()).unwrap(), QueryExecutionPopulation::Unknown);
    assert!(history.accepts_completion(&history));

    let mut unproven = history.clone();
    unproven.population_binding = QueryHistoryPopulationBinding::Unpartitioned;
    assert!(unproven.execution_population(&BTreeMap::new()).is_err());
    assert!(!history.accepts_completion(&unproven));

    let mut changed = history.clone();
    changed.dimensions.get_mut("segment").unwrap().push("c".into());
    assert!(changed.is_valid());
    assert!(!history.accepts_completion(&changed));
}
