use culprit_model::plan::DefinitionPayload;

#[test]
fn the_incident_row_masks_dollar_quotes_with_the_supplied_grammar() {
    let mut incident =
        crate::capture_fixtures::derived_diagnoses::derived_diagnosis_output(false, false).1.incidents.remove(0);
    let canary = "orders-grammar-canary";
    let owner = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL])
        .unwrap()
        .require(&culprit_portable_roster::engine_ids::MSSQL)
        .unwrap();
    let masked = DefinitionPayload::sql_with_grammar(&format!("SELECT $token${canary}$token$"), owner.grammar());
    assert!(!serde_json::to_string(&masked).unwrap().contains(canary));
    *incident.case.participants.entries[0].texts_mut().next().unwrap() = masked;
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    incident
        .redact_for_grammar(roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap().grammar())
        .unwrap();
    assert!(!serde_json::to_string(&incident.case.participants).unwrap().contains(canary));
}
