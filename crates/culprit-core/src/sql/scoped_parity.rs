use culprit_model::error::Result;
use culprit_model::sql::lexer;
use culprit_model::sql::{
    ColumnSort, SortDirection, TablePreviewOptions, check_for_grammar, cte_write_target_for_grammar,
    has_limit_for_grammar, isolated_counter_update_for_grammar,
    lexer::{block_comments_for_grammar, block_comments_in_prefix_for_grammar},
    limit_count_for_grammar, maintenance_statement_for_grammar, offset_count_for_grammar,
    read_only_statement_for_grammar, resolve_write_targets_for_grammar, single_statement_for_grammar,
    table_aliases_for_grammar, table_preview_sql_for_grammar, tables_in_for_grammar,
};

fn comparable<T>(result: Result<T>) -> std::result::Result<T, serde_json::Value> {
    result.map_err(|error| serde_json::to_value(error).unwrap())
}

#[test]
fn scoped_lexical_readers_match_saved_entries() {
    let answers = [
        r#"Ok([[Word("SELECT"), Punct('1')], [Word("SELECT"), Punct('1')]])"#,
        r#"Some([[Word("SELECT"), Punct('1')], [Word("SELECT"), Punct('1')]])"#,
        "Some([])",
        r#"Ok(Some(["/* note */"]))"#,
        r#"Ok([[Word("SELECT"), Word("FROM"), Word("orders")], [Word("SELECT"), Word("FROM"), Word("orders")]])"#,
        "None",
        r#"Some(["'/* literal */'"])"#,
        "Ok(Some([]))",
        r#"Ok([[Word("SELECT"), Quoted("quoted", 34), Word("FROM"), Word("orders")], [Word("SELECT"), Word("FROM"), Word("orders")]])"#,
        r#"Ok([[Word("SELECT"), Punct('$'), Punct('$'), Word("value$$")], [Word("SELECT"), Punct('$'), Punct('$'), Word("value$$")]])"#,
        r#"Some([[Word("SELECT"), Punct('$'), Punct('$'), Word("value$$")], [Word("SELECT"), Punct('$'), Punct('$'), Word("value$$")]])"#,
        "Err(UnclosedQuote)",
        "Err(UnclosedComment)",
        r#"Ok([[Word("SELECT"), Quoted("quoted", 34), Word("FROM"), Word("orders")], [Word("SELECT"), Quoted("quoted", 34), Word("FROM"), Word("orders")]])"#,
        r#"Some([[Word("SELECT"), Quoted("quoted", 34), Word("FROM"), Word("orders")], [Word("SELECT"), Quoted("quoted", 34), Word("FROM"), Word("orders")]])"#,
        r#"Ok([[Word("SELECT")], [Word("SELECT")]])"#,
        r#"Some(["$$value$$"])"#,
        r#"Ok([[Word("SELECT"), Punct('1')], [Word("SELECT"), Punct('1')], [Word("SELECT"), Punct('1')], [Word("SELECT"), Punct('1')]])"#,
        r#"Some([[Word("SELECT"), Punct('1')], [Word("SELECT"), Punct('1')], [Word("SELECT"), Punct('1')], [Word("SELECT"), Punct('1')]])"#,
        r#"Ok([[Word("SELECT"), Word("FROM"), Word("orders")], [Word("SELECT"), Word("FROM"), Word("orders")], [Word("SELECT"), Word("FROM"), Word("orders")], [Word("SELECT"), Word("FROM"), Word("orders")]])"#,
        r#"Ok([[Word("SELECT"), Word("FROM"), Word("orders")], [Word("SELECT"), Word("FROM"), Word("orders")], [Word("SELECT"), Quoted("quoted", 34), Word("FROM"), Word("orders")], [Word("SELECT"), Quoted("quoted", 34), Word("FROM"), Word("orders")]])"#,
        r#"Ok([[Word("SELECT"), Punct('$'), Punct('$'), Word("value$$")], [Word("SELECT"), Punct('$'), Punct('$'), Word("value$$")], [Word("SELECT"), Punct('$'), Punct('$'), Word("value$$")], [Word("SELECT"), Punct('$'), Punct('$'), Word("value$$")]])"#,
        r#"Some([[Word("SELECT"), Punct('$'), Punct('$'), Word("value$$")], [Word("SELECT"), Punct('$'), Punct('$'), Word("value$$")], [Word("SELECT"), Punct('$'), Punct('$'), Word("value$$")], [Word("SELECT"), Punct('$'), Punct('$'), Word("value$$")]])"#,
        r#"Ok([[Word("SELECT"), Punct('1')]])"#,
        r#"Some([[Word("SELECT"), Punct('1')]])"#,
        r#"Ok([[Word("SELECT"), Word("FROM"), Word("orders")]])"#,
        r#"Ok([[Word("SELECT"), Quoted("quoted", 34), Word("FROM"), Word("orders")]])"#,
        r#"Some([[Word("SELECT"), Quoted("quoted", 34), Word("FROM"), Word("orders")]])"#,
        r#"Ok([[Word("SELECT")]])"#,
    ];
    let mut expected = [
        0, 1, 2, 3, 3, 4, 5, 6, 7, 7, 8, 5, 5, 7, 7, 0, 1, 2, 7, 7, 9, 10, 2, 7, 7, 11, 5, 5, 11, 7, 12, 5, 5, 12, 7,
        0, 1, 2, 3, 3, 4, 5, 6, 7, 7, 13, 14, 2, 7, 7, 0, 1, 2, 7, 7, 15, 5, 16, 7, 7, 11, 5, 5, 11, 7, 12, 5, 5, 12,
        7, 0, 1, 2, 3, 3, 4, 5, 6, 7, 7, 13, 14, 2, 7, 7, 0, 1, 2, 7, 7, 15, 5, 16, 7, 7, 11, 5, 5, 11, 7, 12, 5, 5,
        12, 7, 17, 18, 2, 3, 3, 19, 5, 6, 7, 7, 20, 5, 5, 7, 7, 17, 18, 2, 7, 7, 21, 22, 2, 7, 7, 11, 5, 5, 11, 7, 12,
        5, 5, 12, 7, 0, 1, 2, 3, 3, 4, 5, 6, 7, 7, 8, 5, 5, 7, 7, 0, 1, 2, 7, 7, 9, 10, 2, 7, 7, 11, 5, 5, 11, 7, 12,
        5, 5, 12, 7, 23, 24, 2, 3, 3, 25, 5, 6, 7, 7, 26, 27, 2, 7, 7, 23, 24, 2, 7, 7, 28, 5, 16, 7, 7, 11, 5, 5, 11,
        7, 12, 5, 5, 12, 7,
    ]
    .into_iter()
    .map(|index| answers[index]);
    for owner in culprit_portable_roster::builtin_roster().engines() {
        let engine = owner.id();
        let grammar = owner.grammar();
        for sql in [
            "SELECT 1 /* note */",
            "SELECT '/* literal */' FROM orders",
            "SELECT \"quoted\" FROM orders",
            "SELECT 1 -- note",
            "SELECT $$value$$",
            "SELECT 'unfinished",
            "SELECT 1 /* unfinished",
        ] {
            assert_eq!(
                format!("{:?}", lexer::readings_for_grammar(sql, grammar)),
                expected.next().unwrap(),
                "{engine:?}: {sql}"
            );
            assert_eq!(
                format!("{:?}", lexer::literal_free_readings_for_grammar(sql, grammar)),
                expected.next().unwrap(),
                "{engine:?}: {sql}"
            );
            assert_eq!(
                format!("{:?}", lexer::literal_fragments_for_grammar(sql, grammar)),
                expected.next().unwrap(),
                "{engine:?}: {sql}"
            );
            assert_eq!(
                format!("{:?}", block_comments_for_grammar(sql, grammar)),
                expected.next().unwrap(),
                "{engine:?}: {sql}"
            );
            assert_eq!(
                format!("{:?}", block_comments_in_prefix_for_grammar(sql, grammar)),
                expected.next().unwrap(),
                "{engine:?}: {sql}"
            );
        }
    }
    assert!(expected.next().is_none());
}

#[test]
fn scoped_statement_admission_matches_saved_entries() {
    let answers = [
        r#"Ok("SELECT * FROM orders")"#,
        r#"StatementCheck { reads_only: true, verb: "SELECT", warning: None, problem: None, problem_kind: None }"#,
        r#"Ok("SELECT 'semicolon; in text'")"#,
        r#"Err(Object {"code": String("invalid_input"), "detail": Object {"statement": String("multiple")}, "hint": String("Run or explain one statement at a time: select it in the editor first."), "message": String("This text holds more than one statement")})"#,
        r#"StatementCheck { reads_only: false, verb: "", warning: None, problem: Some("This text holds more than one statement"), problem_kind: Some(Multiple) }"#,
        r#"Ok("UPDATE orders SET status = 'open'")"#,
        r#"Err(Object {"code": String("permission_denied"), "hint": String("Send a single SELECT: no writes, DDL, procedure calls or locking reads."), "message": String("Only statements that read data run here")})"#,
        r#"StatementCheck { reads_only: false, verb: "UPDATE", warning: Some("There is no WHERE clause, so this changes every row in the table."), problem: None, problem_kind: None }"#,
        r#"Err(Object {"code": String("invalid_input"), "detail": Object {"statement": Object {"lexical": String("unclosed-quote")}}, "hint": Null, "message": String("A quoted string or name is never closed")})"#,
        r#"StatementCheck { reads_only: false, verb: "", warning: None, problem: Some("A quoted string or name is never closed"), problem_kind: Some(Lexical(UnclosedQuote)) }"#,
        r#"Err(Object {"code": String("invalid_input"), "detail": Object {"statement": String("empty")}, "hint": Null, "message": String("There is no statement to run")})"#,
        r#"StatementCheck { reads_only: false, verb: "", warning: None, problem: Some("There is no statement to run"), problem_kind: Some(Empty) }"#,
    ];
    let mut expected = [0, 0, 1, 2, 2, 1, 3, 3, 4, 5, 6, 7, 8, 8, 9, 10, 10, 11]
        .into_iter()
        .cycle()
        .take(108)
        .map(|index| answers[index]);
    for owner in culprit_portable_roster::builtin_roster().engines() {
        let engine = owner.id();
        let grammar = owner.grammar();
        for sql in [
            " SELECT * FROM orders; -- note",
            "SELECT 'semicolon; in text'",
            "SELECT 1; SELECT 2",
            "UPDATE orders SET status = 'open'",
            "SELECT 'unfinished",
            "/* note */",
        ] {
            assert_eq!(
                format!("{:?}", comparable(single_statement_for_grammar(sql, grammar))),
                expected.next().unwrap(),
                "{engine:?}: {sql}"
            );
            assert_eq!(
                format!("{:?}", comparable(read_only_statement_for_grammar(sql, owner))),
                expected.next().unwrap(),
                "{engine:?}: {sql}"
            );
            assert_eq!(format!("{:?}", check_for_grammar(sql, owner)), expected.next().unwrap(), "{engine:?}: {sql}");
        }
    }
    assert!(expected.next().is_none());
}

#[test]
fn scoped_statement_inspection_matches_saved_entries() {
    let answers = [
        "false",
        "None",
        "[]",
        "true",
        "Some(5.0)",
        "Some(2.0)",
        r#"["orders"]"#,
        r#"["shop.orders", "shop.items"]"#,
        r#"[("o", "shop.orders"), ("i", "shop.items")]"#,
        r#""[order]""#,
        r#""[Order Details]""#,
        r#""[a\"b]""#,
        r#""[a]]b]""#,
        r#""\"order\"""#,
        r#""\"Order Details\"""#,
        r#""\"a\"\"b\"""#,
        r#""\"a]b\"""#,
        r#""`order`""#,
        r#""`Order Details`""#,
        r#""`a\"b`""#,
        r#""`a]b`""#,
    ];
    // RETURNING proves a returned counter on PostgreSQL, YugabyteDB and SQLite only.
    let mut expected = [
        0, 1, 1, 2, 2, 1, 0, 3, 4, 5, 6, 2, 1, 0, 3, 4, 1, 6, 2, 1, 0, 3, 1, 1, 6, 2, 1, 0, 0, 1, 1, 7, 8, 1, 0, 0, 1,
        1, 6, 2, 1, 0, 0, 1, 1, 6, 2, 1, 0, 0, 1, 1, 6, 2, 1, 0, 0, 1, 1, 2, 2, 1, 0, 9, 10, 11, 12, 0, 1, 1, 2, 2, 1,
        0, 3, 4, 5, 6, 2, 1, 0, 3, 4, 1, 6, 2, 1, 0, 3, 1, 1, 6, 2, 1, 0, 0, 1, 1, 7, 8, 1, 0, 0, 1, 1, 6, 2, 1, 0, 0,
        1, 1, 6, 2, 1, 3, 0, 1, 1, 6, 2, 1, 0, 0, 1, 1, 2, 2, 1, 0, 13, 14, 15, 16, 0, 1, 1, 2, 2, 1, 0, 3, 4, 5, 6, 2,
        1, 0, 3, 4, 1, 6, 2, 1, 0, 3, 1, 1, 6, 2, 1, 0, 0, 1, 1, 7, 8, 1, 0, 0, 1, 1, 6, 2, 1, 0, 0, 1, 1, 6, 2, 1, 3,
        0, 1, 1, 6, 2, 1, 0, 0, 1, 1, 2, 2, 1, 0, 13, 14, 15, 16, 0, 1, 1, 2, 2, 1, 0, 3, 4, 5, 6, 2, 1, 0, 3, 4, 5, 6,
        2, 1, 0, 3, 1, 1, 6, 2, 1, 0, 0, 1, 1, 7, 8, 1, 0, 0, 1, 1, 6, 2, 1, 0, 0, 1, 1, 6, 2, 1, 0, 0, 1, 1, 6, 2, 1,
        0, 0, 1, 1, 2, 2, 1, 0, 17, 18, 19, 20, 0, 1, 1, 2, 2, 1, 0, 3, 4, 5, 6, 2, 1, 0, 3, 4, 5, 6, 2, 1, 0, 3, 1, 1,
        6, 2, 1, 0, 0, 1, 1, 7, 8, 1, 0, 0, 1, 1, 6, 2, 1, 0, 0, 1, 1, 6, 2, 1, 3, 0, 1, 1, 6, 2, 1, 0, 0, 1, 1, 2, 2,
        1, 0, 13, 14, 15, 16, 0, 1, 1, 2, 2, 1, 0, 3, 4, 5, 6, 2, 1, 0, 3, 4, 1, 6, 2, 1, 0, 3, 1, 1, 6, 2, 1, 0, 0, 1,
        1, 7, 8, 1, 0, 0, 1, 1, 6, 2, 1, 0, 0, 1, 1, 6, 2, 1, 0, 0, 1, 1, 6, 2, 1, 0, 0, 1, 1, 2, 2, 1, 0, 17, 18, 19,
        20,
    ]
    .into_iter()
    .map(|index| answers[index]);
    for owner in culprit_portable_roster::builtin_roster().engines() {
        let engine = owner.id();
        let grammar = owner.grammar();
        for sql in [
            "SELECT 1 /* LIMIT 7 */",
            "SELECT id FROM orders LIMIT 5 OFFSET 2",
            "SELECT id FROM orders LIMIT 2, 5",
            "SELECT id FROM orders LIMIT ?",
            "SELECT * FROM shop.orders AS o JOIN shop.items AS i ON i.id = o.id",
            "WITH q AS (SELECT id FROM orders) UPDATE orders SET seq = seq + 1",
            "UPDATE orders SET seq = seq + 1 RETURNING seq",
            "UPDATE orders SET seq = seq + 1, total = 0",
            "CREATE INDEX by_id ON orders(id)",
        ] {
            assert_eq!(
                format!("{:?}", has_limit_for_grammar(sql, grammar)),
                expected.next().unwrap(),
                "{engine:?}: {sql}"
            );
            assert_eq!(
                format!("{:?}", limit_count_for_grammar(sql, grammar)),
                expected.next().unwrap(),
                "{engine:?}: {sql}"
            );
            assert_eq!(
                format!("{:?}", offset_count_for_grammar(sql, grammar)),
                expected.next().unwrap(),
                "{engine:?}: {sql}"
            );
            assert_eq!(
                format!("{:?}", tables_in_for_grammar(sql, grammar)),
                expected.next().unwrap(),
                "{engine:?}: {sql}"
            );
            assert_eq!(
                format!("{:?}", table_aliases_for_grammar(sql, grammar)),
                expected.next().unwrap(),
                "{engine:?}: {sql}"
            );
            assert_eq!(
                format!("{:?}", cte_write_target_for_grammar(sql, grammar)),
                expected.next().unwrap(),
                "{engine:?}: {sql}"
            );
            assert_eq!(
                format!("{:?}", isolated_counter_update_for_grammar(sql, grammar, "seq")),
                expected.next().unwrap(),
                "{engine:?}: {sql}"
            );
        }
        for name in ["order", "Order Details", "a\"b", "a]b"] {
            assert_eq!(
                format!("{:?}", grammar.quote_strict(name).unwrap()),
                expected.next().unwrap(),
                "{engine:?}: {name}"
            );
        }
    }
    assert!(expected.next().is_none());
}

#[test]
fn scoped_preview_matches_saved_entry() {
    let answers = [
        r#"Ok("SELECT TOP (100) * FROM [app].[orders] ORDER BY [order] DESC")"#,
        r#"Ok("SELECT TOP (100) * FROM [app].[orders] WHERE (\nstatus = 'open'\n) ORDER BY [order] DESC")"#,
        r#"Ok("SELECT TOP (100) * FROM [app].[orders] WHERE (\nid > 1 -- note\n) ORDER BY [order] DESC")"#,
        r#"Err(Object {"code": String("invalid_input"), "detail": Object {"statement": Object {"lexical": String("unclosed-quote")}}, "hint": Null, "message": String("A quoted string or name is never closed")})"#,
        r#"Ok("SELECT * FROM \"app\".\"orders\" ORDER BY \"order\" DESC LIMIT 100")"#,
        r#"Ok("SELECT * FROM \"app\".\"orders\" WHERE (\nstatus = 'open'\n) ORDER BY \"order\" DESC LIMIT 100")"#,
        r#"Ok("SELECT * FROM \"app\".\"orders\" WHERE (\nid > 1 -- note\n) ORDER BY \"order\" DESC LIMIT 100")"#,
        r#"Ok("SELECT * FROM `app`.`orders` ORDER BY `order` DESC LIMIT 100")"#,
        r#"Ok("SELECT * FROM `app`.`orders` WHERE (\nstatus = 'open'\n) ORDER BY `order` DESC LIMIT 100")"#,
        r#"Ok("SELECT * FROM `app`.`orders` WHERE (\nid > 1 -- note\n) ORDER BY `order` DESC LIMIT 100")"#,
    ];
    let mut expected = [0, 1, 2, 3, 4, 5, 6, 3, 4, 5, 6, 3, 7, 8, 9, 3, 4, 5, 6, 3, 7, 8, 9, 3]
        .into_iter()
        .map(|index| answers[index]);
    let roster = culprit_portable_roster::builtin_roster();
    for owner in roster.engines() {
        for filter in [None, Some("status = 'open'"), Some("id > 1 -- note"), Some("id = 'unfinished")] {
            let options = TablePreviewOptions {
                schema: "app".into(),
                table: "orders".into(),
                filter: filter.map(str::to_owned),
                order: Some(ColumnSort { column: "order".into(), direction: SortDirection::Desc }),
                limit: 100,
            };
            assert_eq!(
                format!("{:?}", comparable(table_preview_sql_for_grammar(owner.grammar(), &options))),
                expected.next().unwrap(),
                "{owner:?}: {filter:?}"
            );
        }
    }
    assert!(expected.next().is_none());
}

#[test]
fn preview_cannot_receive_grammar_from_an_excluded_or_mismatched_route() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    let route = culprit_protocol::connection::ConnectionSpec {
        engine: Some(culprit_portable_roster::engine_ids::MYSQL),
        ..Default::default()
    };
    let options = TablePreviewOptions {
        schema: "shop".into(),
        table: "preview-sample".into(),
        filter: None,
        order: None,
        limit: 1,
    };
    let from_route = |owner: culprit_model::ResolvedEngine| {
        let checked = crate::ResolvedConnection::open(&route, owner)?;
        table_preview_sql_for_grammar(checked.engine().grammar(), &options)
    };
    let excluded = roster.require(&culprit_portable_roster::engine_ids::MYSQL).and_then(from_route).unwrap_err();
    let mismatched = from_route(roster.require(&culprit_portable_roster::engine_ids::SQLITE).unwrap()).unwrap_err();
    assert_eq!(excluded.code, culprit_model::error::ErrorCode::InvalidInput);
    for error in [excluded, mismatched] {
        assert!(!serde_json::to_string(&error).unwrap().contains("preview-sample"));
    }
}

#[test]
fn scoped_maintenance_matches_saved_entry() {
    let answers = [
        "Ok(Some(IndexCreate))",
        "Ok(Some(IndexRebuild))",
        "Ok(None)",
        r#"Err(Object {"code": String("invalid_input"), "detail": Object {"statement": Object {"lexical": String("unclosed-quote")}}, "hint": Null, "message": String("A quoted string or name is never closed")})"#,
        "Ok(Some(Statistics))",
        "Ok(Some(Vacuum))",
        r#"Err(Object {"code": String("invalid_input"), "hint": Null, "message": String("The telemetry source returned missing, invalid or unsupported fields.")})"#,
    ];
    let mut expected =
        [0, 1, 2, 2, 2, 3, 0, 2, 4, 5, 2, 3, 0, 2, 4, 5, 2, 3, 0, 2, 6, 2, 2, 3, 0, 2, 4, 5, 2, 3, 2, 2, 2, 2, 2, 3]
            .into_iter()
            .map(|index| answers[index]);
    for owner in culprit_portable_roster::builtin_roster().engines() {
        let engine = owner.id();
        for sql in [
            "CREATE INDEX by_id ON orders(id)",
            "ALTER INDEX by_id ON orders REBUILD",
            "ANALYZE orders",
            "VACUUM",
            "SELECT 'VACUUM'",
            "SELECT 'unfinished",
        ] {
            assert_eq!(
                format!("{:?}", comparable(maintenance_statement_for_grammar(sql, owner.grammar()))),
                expected.next().unwrap(),
                "{engine:?}: {sql}"
            );
        }
    }
    assert!(expected.next().is_none());
}

#[test]
fn scoped_write_target_resolution_matches_saved_entry() {
    let source: crate::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.json")).unwrap();
    for owner in culprit_portable_roster::builtin_roster().engines() {
        let engine = owner.id();
        let mut scoped = source.clone();
        scoped.server.engine = engine.clone();
        scoped.workload.as_mut().unwrap().queries[0].text =
            "WITH q AS (SELECT id FROM orders) UPDATE q SET seq = seq + 1".into();
        resolve_write_targets_for_grammar(&mut scoped.workload.as_mut().unwrap().queries, owner.grammar());
        assert_eq!(scoped.queries()[0].resolved_write_target.as_deref(), Some("orders"), "{engine:?}");

        scoped.workload.as_mut().unwrap().queries[0].text =
            "WITH q AS (SELECT id FROM orders) UPDATE orders SET seq = seq + 1".into();
        resolve_write_targets_for_grammar(&mut scoped.workload.as_mut().unwrap().queries, owner.grammar());

        let mut expected = source.clone();
        expected.server.engine = engine.clone();
        let query = &mut expected.workload.as_mut().unwrap().queries[0];
        query.text = "WITH q AS (SELECT id FROM orders) UPDATE orders SET seq = seq + 1".into();
        query.resolved_write_target = None;
        assert_eq!(serde_json::to_value(scoped).unwrap(), serde_json::to_value(expected).unwrap(), "{engine:?}");
    }
}

#[test]
fn the_existing_lexer_retains_exact_literal_fragments_and_all_other_views_keep_their_safety_policy() {
    let roster = culprit_portable_roster::builtin_roster();
    let mssql_grammar = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar();
    let postgres_grammar =
        crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES).grammar();
    use culprit_model::sql::lexer::{literal_fragments_for_grammar, literal_free_readings_for_grammar};
    assert_eq!(
        literal_fragments_for_grammar("USE HINT(/*'not a literal'*/'QUERY_PLAN_PROFILE')", mssql_grammar),
        Some(vec!["'QUERY_PLAN_PROFILE'"])
    );
    assert!(literal_fragments_for_grammar("USE HINT(\"QUERY_PLAN_PROFILE\")", mssql_grammar).is_none());
    assert!(literal_free_readings_for_grammar("MAXDOP '1'", mssql_grammar).is_none());
    assert!(literal_free_readings_for_grammar("MAXDOP 1 /*'comment only'*/", mssql_grammar).is_some());
    assert_eq!(
        literal_fragments_for_grammar("SELECT E'escaped\\value'", postgres_grammar),
        Some(vec!["E'escaped\\value'"])
    );
    assert_eq!(literal_fragments_for_grammar("SELECT $$quoted$$", postgres_grammar), Some(vec!["$$quoted$$"]));
    for fixture_owner in roster.engines() {
        assert!(literal_free_readings_for_grammar("SELECT 'value'", fixture_owner.grammar()).is_none());
        assert!(literal_free_readings_for_grammar("SELECT 1 /* 'comment' */", fixture_owner.grammar()).is_some());
    }
}
