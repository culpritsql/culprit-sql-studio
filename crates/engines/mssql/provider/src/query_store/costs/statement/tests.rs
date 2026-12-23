use super::*;
use culprit_model::Counter;

fn from_definition(definition: &Definition) -> Option<CompilationStatement> {
    CompilationStatement::from_definition_in(definition, culprit_mssql_portable::PROFILE.grammar())
}
fn definition() -> Definition {
    let native = Compilation::decode(&crate::query_store::tests::compilation_row()).unwrap();
    Definition {
        id: native.identity.query_id.clone(),
        query: Some(native.identity),
        plan: None,
        origin: StatementOrigin::Application,
        variant_family: None,
        object_name: None,
        payload: Payload::Text("SELECT id FROM dbo.orders WHERE id=987654321 OPTION (RECOMPILE)".into()),
    }
}

#[test]
fn qualified_complete_definition_is_redacted_bounded_and_bound_by_full_native_incarnation() {
    let definition = definition();
    let statement = from_definition(&definition).unwrap();
    let DefinitionPayload::Available { text, recompile_on_execution, .. } = &statement.statement else { panic!() };
    assert_eq!(*recompile_on_execution, Some(true));
    assert_eq!(text, "SELECT id FROM dbo.orders WHERE id=? …");
    assert!(!text.contains("987654321"));
    assert!(!text.contains("OPTION"));

    let mut plain_def = definition.clone();
    plain_def.payload = Payload::Text("SELECT id FROM dbo.orders WHERE id=987654321".into());
    let plain_stmt = from_definition(&plain_def).unwrap();
    assert_eq!(plain_stmt.statement.recompile_on_execution(), Some(false));
    let mut native = Compilation::decode(&crate::query_store::tests::compilation_row()).unwrap();
    assert!(bind_statement(&mut native, [Some(&statement), Some(&statement)]));
    assert_eq!(native.observation().statement, statement.statement);
    assert_eq!(native.observation().origin, StatementOrigin::Application);
    for qualifier in ["context_settings_id", "object_id", "query_hash", "initial_compile_at"] {
        let mut changed = statement.clone();
        changed.identity.qualifiers.insert(qualifier.into(), "another-incarnation".into());
        assert!(!bind_statement(&mut native, [Some(&changed)]));
        assert!(!native.observation().statement.is_available());
        assert_eq!(native.observation().compilations, Counter::new(9_007_199_254_740_993));
    }
}

#[test]
fn missing_optional_definition_and_conflicting_duplicates_never_choose_a_representative() {
    let statement = from_definition(&definition()).unwrap();
    let mut native = Compilation::decode(&crate::query_store::tests::compilation_row()).unwrap();
    assert!(bind_statement(&mut native, [Some(&statement), None]));
    assert!(!native.statement.is_available());
    let mut conflicting = statement.clone();
    conflicting.statement = DefinitionPayload::sql_with_grammar(
        "SELECT id FROM dbo.changed OPTION (RECOMPILE)",
        crate::DRIVER.owner().grammar(),
    );
    assert!(!bind_statement(&mut native, [Some(&statement), Some(&conflicting)]));
    assert_eq!(native.origin, StatementOrigin::Unknown);
}

#[test]
fn oversized_or_unavailable_definitions_keep_their_explicit_unknown_policy() {
    let mut definition = definition();
    definition.payload =
        Payload::Text(format!("SELECT {} OPTION (RECOMPILE)", "x".repeat(MAX_RETAINED_STATEMENT_BYTES)));
    let statement = from_definition(&definition).unwrap();
    assert_eq!(statement.statement, DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized });
    assert_eq!(statement.statement.recompile_on_execution(), None);
    for reason in [PayloadUnavailable::Missing, PayloadUnavailable::Restricted, PayloadUnavailable::Encrypted] {
        definition.payload = Payload::Unavailable(reason);
        let statement = from_definition(&definition).unwrap();
        assert_eq!(statement.statement, DefinitionPayload::Unavailable { reason });
        assert_eq!(statement.statement.recompile_on_execution(), None);
    }
    definition.query.as_mut().unwrap().query_id = "44".into();
    assert!(from_definition(&definition).is_none());
}
