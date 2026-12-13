use culprit_model::plan::DefinitionPayload;

#[test]
fn the_incident_row_masks_dollar_quotes_with_the_supplied_grammar() {
    let mut incident = culprit_workspace::capture_fixtures::derived_diagnoses::derived_diagnosis_output(false, false)
        .1
        .incidents
        .remove(0);
    let query = incident.affected_queries.first_mut().unwrap();
    let canary = "orders-grammar-canary";
    let owner = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL])
        .unwrap()
        .require(&culprit_portable_roster::engine_ids::MSSQL)
        .unwrap();
    query.sql = DefinitionPayload::sql_with_grammar(&format!("SELECT $token${canary}$token$"), owner.grammar());
    assert!(!serde_json::to_string(&query.sql).unwrap().contains(canary));
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    incident
        .redact_for_grammar(roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap().grammar())
        .unwrap();
    assert!(!serde_json::to_string(&incident.affected_queries[0].sql).unwrap().contains(canary));
}
