use super::*;
use crate::{Engine, Result};

fn comparable<T>(result: Result<T>) -> std::result::Result<T, serde_json::Value> {
    result.map_err(|error| serde_json::to_value(error).unwrap())
}

#[test]
fn scoped_lexical_readers_match_saved_entries() {
    for engine in Engine::ALL {
        let grammar = engine.grammar();
        for sql in [
            "SELECT 1 /* note */",
            "SELECT '/* literal */' FROM orders",
            "SELECT \"quoted\" FROM orders",
            "SELECT 1 -- note",
            "SELECT $$value$$",
            "SELECT 'unfinished",
            "SELECT 1 /* unfinished",
        ] {
            assert_eq!(lexer::readings_for_grammar(sql, grammar), lexer::readings(sql, engine), "{engine:?}: {sql}");
            assert_eq!(
                lexer::literal_free_readings_for_grammar(sql, grammar),
                lexer::literal_free_readings(sql, engine),
                "{engine:?}: {sql}",
            );
            assert_eq!(
                lexer::literal_fragments_for_grammar(sql, grammar),
                lexer::literal_fragments(sql, engine),
                "{engine:?}: {sql}",
            );
            assert_eq!(block_comments_for_grammar(sql, grammar), block_comments(sql, engine), "{engine:?}: {sql}");
            assert_eq!(
                block_comments_in_prefix_for_grammar(sql, grammar),
                block_comments_in_prefix(sql, engine),
                "{engine:?}: {sql}",
            );
        }
    }
}

#[test]
fn scoped_statement_admission_matches_saved_entries() {
    for owner in crate::builtin_roster().engines() {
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
                comparable(single_statement_for_grammar(sql, grammar)),
                comparable(single_statement(sql, engine)),
                "{engine:?}: {sql}",
            );
            assert_eq!(
                comparable(read_only_statement_for_grammar(sql, owner)),
                comparable(read_only_statement(sql, engine)),
                "{engine:?}: {sql}",
            );
            assert_eq!(check_for_grammar(sql, owner), check(sql, engine), "{engine:?}: {sql}");
        }
    }
}

#[test]
fn scoped_statement_inspection_matches_saved_entries() {
    for engine in Engine::ALL {
        let grammar = engine.grammar();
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
            assert_eq!(has_limit_for_grammar(sql, grammar), has_limit(sql, engine), "{engine:?}: {sql}");
            assert_eq!(limit_count_for_grammar(sql, grammar), limit_count(sql, engine), "{engine:?}: {sql}");
            assert_eq!(offset_count_for_grammar(sql, grammar), offset_count(sql, engine), "{engine:?}: {sql}");
            assert_eq!(tables_in_for_grammar(sql, grammar), tables_in(sql, engine), "{engine:?}: {sql}");
            assert_eq!(table_aliases_for_grammar(sql, grammar), table_aliases(sql, engine), "{engine:?}: {sql}");
            assert_eq!(cte_write_target_for_grammar(sql, grammar), cte_write_target(sql, engine), "{engine:?}: {sql}");
            assert_eq!(
                isolated_counter_update_for_grammar(sql, grammar, "seq"),
                isolated_counter_update(sql, engine, "seq"),
                "{engine:?}: {sql}",
            );
        }
        for name in ["order", "Order Details", "a\"b", "a]b"] {
            assert_eq!(grammar.quote_strict(name), crate::dialect::quote_strict(engine, name), "{engine:?}: {name}");
        }
    }
}

#[test]
fn scoped_preview_matches_saved_entry() {
    let roster = crate::builtin_roster();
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
                comparable(table_preview_sql_for_grammar(owner.grammar(), &options)),
                comparable(table_preview_sql(owner.id(), &options)),
                "{owner:?}: {filter:?}",
            );
        }
    }
}

#[test]
fn preview_cannot_receive_grammar_from_an_excluded_or_mismatched_route() {
    let roster = crate::Roster::new([Engine::Sqlite]).unwrap();
    let route = crate::ConnectionSpec { engine: Some(Engine::Mysql), ..Default::default() };
    let options = TablePreviewOptions {
        schema: "shop".into(),
        table: "preview-sample".into(),
        filter: None,
        order: None,
        limit: 1,
    };
    let from_route = |owner: crate::ResolvedEngine| {
        let checked = crate::ResolvedConnection::open(&route, owner)?;
        table_preview_sql_for_grammar(checked.engine().grammar(), &options)
    };
    let excluded = roster.require(&Engine::Mysql).and_then(from_route).unwrap_err();
    let mismatched = from_route(roster.require(&Engine::Sqlite).unwrap()).unwrap_err();
    assert_eq!(excluded.code, crate::ErrorCode::InvalidInput);
    for error in [excluded, mismatched] {
        assert!(!serde_json::to_string(&error).unwrap().contains("preview-sample"));
    }
}

#[cfg(feature = "telemetry")]
#[test]
fn scoped_maintenance_matches_saved_entry() {
    for engine in Engine::ALL {
        for sql in [
            "CREATE INDEX by_id ON orders(id)",
            "ALTER INDEX by_id ON orders REBUILD",
            "ANALYZE orders",
            "VACUUM",
            "SELECT 'VACUUM'",
            "SELECT 'unfinished",
        ] {
            assert_eq!(
                comparable(maintenance_statement_for_grammar(sql, engine.grammar())),
                comparable(maintenance_statement(sql, engine)),
                "{engine:?}: {sql}",
            );
        }
    }
}

#[cfg(feature = "telemetry")]
#[test]
fn scoped_write_target_resolution_matches_saved_entry() {
    let source: crate::Snapshot = serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.json")).unwrap();
    for engine in Engine::ALL {
        let mut saved = source.clone();
        saved.server.engine = engine;
        saved.workload.as_mut().unwrap().queries[0].text =
            "WITH q AS (SELECT id FROM orders) UPDATE orders SET seq = seq + 1".into();
        let mut scoped = saved.clone();
        resolve_write_targets_for_grammar(&mut scoped, engine.grammar());
        resolve_write_targets(&mut saved);
        assert_eq!(serde_json::to_value(scoped).unwrap(), serde_json::to_value(saved).unwrap(), "{engine:?}");
    }
}
