use super::{EngineAccess, TableDdlRenderer, base_table};

#[test]
fn clickhouse_uses_only_the_captured_definition_even_when_the_generic_catalog_has_a_table() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::CLICKHOUSE]).unwrap();
    let engine =
        EngineAccess::admitted(crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::CLICKHOUSE));
    let mut table = base_table("analytics", "events");
    table.kind = Some("virtual".into());
    let missing = TableDdlRenderer::new(engine).render(&table, &[], &[], &[]);
    assert!(!missing.original);
    let [item] = missing.items.as_slice() else { panic!("one missing-definition note") };
    assert!(item.sql.is_none());
    assert_eq!(item.note, Some(culprit_model::message!("provider.clickhouse.ddl")));

    table.definition = Some("CREATE TABLE analytics.events (id UInt64) ENGINE = MergeTree ORDER BY id;;\n".into());
    let captured = TableDdlRenderer::new(engine).render(&table, &[], &[], &[]);
    assert!(captured.original);
    let profile = engine.profile();
    assert_eq!(
        captured.render_text(culprit_model::AdviceDisclosure::Granted, profile.dialect(), profile.grammar()).unwrap(),
        "CREATE TABLE analytics.events (id UInt64) ENGINE = MergeTree ORDER BY id;"
    );
    assert_eq!(captured.items.len(), 1);
    assert!(captured.items[0].note.is_none());
}

#[test]
fn a_foreign_table_kind_cannot_change_the_selected_owners_definition() {
    use culprit_portable_roster::engine_ids::{CLICKHOUSE, MSSQL, MYSQL, POSTGRES, SQLITE, YUGABYTE};

    let roster = culprit_portable_roster::builtin_roster();
    for owner in [MSSQL, MYSQL, POSTGRES, SQLITE, YUGABYTE, CLICKHOUSE] {
        let engine = EngineAccess::admitted(crate::test_support::engine(&roster, &owner));
        for original in [None, Some("CREATE TABLE inventory.stock (id int)")] {
            let mut table = base_table("inventory", "stock");
            table.definition = original.map(str::to_owned);
            let expected = TableDdlRenderer::new(engine).render(&table, &[], &[], &[]);
            for kind in ["hypertable", "timescale-unresolved", "virtual"] {
                if (owner == POSTGRES && kind != "virtual") || (owner == SQLITE && kind == "virtual") {
                    continue;
                }
                table.kind = Some(kind.to_owned());
                assert_eq!(
                    TableDdlRenderer::new(engine).render(&table, &[], &[], &[]),
                    expected,
                    "{owner:?} with foreign catalog kind {kind} and definition {original:?}"
                );
            }
        }
    }
}

#[test]
fn managed_tables_keep_their_owners_capture_and_refusal_rules() {
    use culprit_portable_roster::engine_ids::{POSTGRES, YUGABYTE};
    let roster = culprit_portable_roster::builtin_roster();
    let pg = EngineAccess::admitted(crate::test_support::engine(&roster, &POSTGRES));
    let yb = EngineAccess::admitted(crate::test_support::engine(&roster, &YUGABYTE));
    let mut table = base_table("inventory", "stock");
    let missing = TableDdlRenderer::new(yb).render(&table, &[], &[], &[]);
    assert_eq!(missing.items.len(), 1);
    assert_eq!(missing.items[0].note, Some(culprit_model::message!("ui.schema_model.docdb_missing")));
    table.definition = Some("CREATE TABLE inventory.stock (id int)".into());
    let captured = TableDdlRenderer::new(yb).render(&table, &[], &[], &[]);
    assert!(captured.original);
    assert_eq!(captured.items.len(), 1);
    assert_eq!(
        captured.items[0].sql,
        Some(culprit_model::SuggestedSql::engine_statement("CREATE TABLE inventory.stock (id int);"))
    );
    for kind in ["hypertable", "timescale-unresolved"] {
        table.kind = Some(kind.into());
        let managed = TableDdlRenderer::new(pg).render(&table, &[], &[], &[]);
        assert!(managed.original);
        assert_eq!(managed.items.len(), 1);
        assert!(managed.items[0].sql.is_none());
        assert_eq!(managed.items[0].note, Some(culprit_model::message!("ui.schema_model.timescale")));
    }
}

#[test]
fn an_unavailable_sqlite_generated_column_cannot_recommend_exporting_ysql() {
    let roster = culprit_portable_roster::builtin_roster();
    let engine =
        EngineAccess::admitted(crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::SQLITE));
    let mut table = base_table("main", "orders");
    let generated = culprit_model::catalog::ColumnInfo {
        schema: table.schema.clone(),
        table: table.name.clone(),
        name: "total".into(),
        data_type: "INTEGER".into(),
        nullable: false,
        generated: true,
        default: None,
        ordinal: 1,
    };
    let ddl = TableDdlRenderer::new(engine).render(&table, &[&generated], &[], &[]);
    let [item] = ddl.items.as_slice() else { panic!("one missing-definition note") };
    assert!(item.sql.is_none());
    assert_eq!(item.note, Some(culprit_model::message!("ui.schema_model.generated_column_missing")));

    let original = "CREATE TABLE orders (amount INTEGER, total INTEGER AS (amount * 2));";
    table.definition = Some(original.to_owned());
    let captured = TableDdlRenderer::new(engine).render(&table, &[&generated], &[], &[]);
    assert_eq!(captured.items.len(), 1);
    assert_eq!(captured.items[0].sql, Some(culprit_model::SuggestedSql::engine_statement(original)));
}
