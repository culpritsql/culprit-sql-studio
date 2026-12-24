use culprit_mssql::test_support::type_schema::schema;
use culprit_portable_roster::BuiltinPlanExt;

#[test]
fn saved_companion_preserves_valid_current_schema_and_refuses_invalid_context() {
    let mut plan = culprit_portable_roster::BuiltinPlan::new(crate::plan::plan_fixture(
        culprit_portable_roster::engine_ids::MSSQL,
    ))
    .unwrap();
    plan.set_current_type_schema(Some(Box::new(schema()))).unwrap();
    let encoded = serde_json::to_value(&plan).unwrap();
    let decoded: culprit_portable_roster::BuiltinPlan = serde_json::from_value(encoded.clone()).unwrap();
    assert_eq!(decoded.mssql_facts(), plan.mssql_facts());
    for case in ["empty-types", "partial-unavailable"] {
        let mut invalid = encoded.clone();
        let schema = &mut invalid["native"]["facts"]["current_type_schema"];
        match case {
            "empty-types" => schema["types"] = serde_json::json!([]),
            _ => schema["status"] = "restricted".into(),
        }
        assert!(serde_json::from_value::<culprit_portable_roster::BuiltinPlan>(invalid).is_err(), "{case}");
    }
}
