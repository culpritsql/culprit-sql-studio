use super::*;
use serde_json::json;

#[test]
fn definition_delivery_mode_is_explicit_and_immutable_at_completion() {
    let history: QueryHistoryDescription = serde_json::from_value(json!({
        "interval": { "native_id": "period-4", "from": "2026-01-08T03:04:05Z", "until": "2026-01-08T04:04:05Z" },
        "recording": { "kind": "throughout" },
        "query_ids": { "kind": "in-target" },
        "population_binding": { "kind": "unknown" },
        "waits": null,
        "dimensions": {},
        "native_properties": {}
    }))
    .unwrap();
    assert!(history.is_valid());
    assert!(!history.uses_versioned_definitions());
    let mut versioned = history.clone();
    versioned
        .native_properties
        .insert(QueryHistoryDescription::DEFINITION_MODE.into(), QueryHistoryDescription::VERSIONED_DEFINITIONS.into());
    assert!(versioned.uses_versioned_definitions());
    assert!(versioned.accepts_completion(&versioned));
    assert!(!history.accepts_completion(&versioned));
    assert!(!versioned.accepts_completion(&history));
    versioned.native_properties.insert(QueryHistoryDescription::DEFINITION_MODE.into(), "unknown".into());
    assert!(!versioned.is_valid());
    assert!(!versioned.uses_versioned_definitions());
}

#[test]
fn round_trip_preserves_unknown_population_and_cannot_invent_membership_at_completion() {
    let wire = json!({
        "interval": { "native_id": "period-4", "from": "2026-01-08T03:04:05Z", "until": "2026-01-08T04:04:05Z" },
        "recording": { "kind": "throughout" },
        "query_ids": { "kind": "in-target" },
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

#[test]
fn a_read_may_say_at_its_end_only_that_the_waits_are_missing() {
    let meaning = |name: &str| json!({ "native_name": name, "disposition": { "kind": "ignore" } });
    let history: QueryHistoryDescription = serde_json::from_value(json!({
        "interval": { "native_id": "period-4", "from": "2026-01-08T03:04:05Z", "until": "2026-01-08T04:04:05Z" },
        "recording": { "kind": "throughout" },
        "query_ids": { "kind": "in-target" },
        "population_binding": { "kind": "unknown" },
        "waits": { "capture": "enabled", "coverage": "qualified", "categories": { "3": meaning("Lock") } },
        "dimensions": {},
        "native_properties": {}
    }))
    .unwrap();
    let completed = |change: &dyn Fn(&mut serde_json::Value)| {
        let mut wire = serde_json::to_value(&history).unwrap();
        change(&mut wire["waits"]);
        let completed: QueryHistoryDescription = serde_json::from_value(wire).unwrap();
        assert!(completed.is_valid());
        history.accepts_completion(&completed)
    };
    assert!(completed(&|_| {}));
    assert!(completed(&|waits| waits["capture"] = json!("unavailable")));

    assert!(!completed(&|waits| waits["capture"] = json!("disabled")));
    assert!(!completed(&|waits| waits["coverage"] = json!("unverified")));
    assert!(!completed(&|waits| *waits = json!(null)));
    assert!(!completed(&|waits| {
        waits["capture"] = json!("unavailable");
        waits["categories"] = json!({ "3": meaning("Lock"), "4": meaning("Latch") });
    }));
}

#[test]
fn a_history_that_says_who_read_it_names_the_database_and_its_role() {
    use culprit_model::{DatabaseIdentity, EngineId};
    let from = |incarnation: Option<&str>, database_writable| {
        let engine = EngineId::from_static("test-extension");
        let mut database = DatabaseIdentity::server(engine, "app", "fixture.invalid", 1433, None);
        database.incarnation = incarnation.map(Into::into);
        let reader = NativeReadContext {
            target: database.into(),
            partition: crate::SourcePartition::Target,
            observed_from: "2026-01-08T05:04:05Z".into(),
            observed_until: "2026-01-08T05:04:06Z".into(),
            database_writable,
        };
        let history: QueryHistoryDescription = serde_json::from_value(json!({
            "interval": { "native_id": "period-4", "from": "2026-01-08T03:04:05Z", "until": "2026-01-08T04:04:05Z" },
            "acquisition_owner": reader,
            "recording": { "kind": "throughout" },
            "query_ids": { "kind": "in-target" },
            "population_binding": { "kind": "unknown" },
            "waits": null,
            "dimensions": {},
            "native_properties": {}
        }))
        .unwrap();
        history.is_valid()
    };
    assert!(from(Some("created"), Some(true)) && from(Some("created"), Some(false)));
    assert!(!from(Some("created"), None), "nobody knows its role");
    assert!(!from(None, Some(true)), "another database can have this name");
}
