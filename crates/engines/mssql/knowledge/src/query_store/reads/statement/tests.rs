use super::fixture::{definition, from_definition};
use super::*;
use culprit_model::Counter;

#[test]
fn qualified_complete_definition_is_redacted_bounded_and_bound_by_full_native_incarnation() {
    let definition = definition();
    let statement = from_definition(&definition).unwrap();
    let DefinitionPayload::Available { text, recompile_on_execution, .. } = &statement.statement else { panic!() };
    assert_eq!(*recompile_on_execution, Some(true));
    assert_eq!(text, "SELECT id FROM dbo.orders WHERE id=? OPTION (RECOMPILE)");
    assert!(!text.contains("987654321"));

    let mut plain_def = definition.clone();
    plain_def.payload = Payload::Text("SELECT id FROM dbo.orders WHERE id=987654321".into());
    let plain_stmt = from_definition(&plain_def).unwrap();
    assert_eq!(plain_stmt.statement.recompile_on_execution(), Some(false));
    let mut native = Compilation::decode(&crate::query_store::reads::fixture::compilation_row()).unwrap();
    assert!(bind_statement(&mut native, [Some(&statement), Some(&statement)]));
    assert_eq!(native.observation(&culprit_protocol::QueryIdGeneration::InTarget).statement, statement.statement);
    assert_eq!(native.observation(&culprit_protocol::QueryIdGeneration::InTarget).origin, StatementOrigin::Application);
    for qualifier in ["context_settings_id", "object_id", "query_hash", "initial_compile_at"] {
        let mut changed = statement.clone();
        changed.identity.qualifiers.insert(qualifier.into(), "another-incarnation".into());
        assert!(!bind_statement(&mut native, [Some(&changed)]));
        assert!(!native.observation(&culprit_protocol::QueryIdGeneration::InTarget).statement.is_available());
        assert_eq!(
            native.observation(&culprit_protocol::QueryIdGeneration::InTarget).compilations,
            Counter::new(9_007_199_254_740_993)
        );
    }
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
