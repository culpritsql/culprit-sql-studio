use super::{EngineAccess, base_table, table_ddl_refs};

#[test]
fn clickhouse_uses_only_the_captured_definition_even_when_the_generic_catalog_has_a_table() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::CLICKHOUSE]).unwrap();
    let engine =
        EngineAccess::admitted(crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::CLICKHOUSE));
    let mut table = base_table("analytics", "events");
    table.kind = Some("virtual".into());
    let missing = table_ddl_refs(engine, &table, &[], &[], &[]);
    assert!(!missing.original);
    let [item] = missing.items.as_slice() else { panic!("one missing-definition note") };
    assert!(item.sql.is_none());
    assert_eq!(item.note, Some(culprit_model::message!("provider.clickhouse.ddl")));

    table.definition = Some("CREATE TABLE analytics.events (id UInt64) ENGINE = MergeTree ORDER BY id;;\n".into());
    let captured = table_ddl_refs(engine, &table, &[], &[], &[]);
    assert!(captured.original);
    let profile = engine.profile();
    assert_eq!(
        captured.render_text(culprit_model::AdviceDisclosure::Granted, profile.dialect(), profile.grammar()).unwrap(),
        "CREATE TABLE analytics.events (id UInt64) ENGINE = MergeTree ORDER BY id;"
    );
    assert_eq!(captured.items.len(), 1);
    assert!(captured.items[0].note.is_none());
}
