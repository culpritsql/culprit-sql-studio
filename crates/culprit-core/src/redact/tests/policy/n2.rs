//! Rule N2 & N3 failing-first corpus: two-part leading qualifiers on database-leading vs schema-leading engines.

use super::{assert_sql_clean, grammar_of};
use culprit_model::sql::redact_sql_for_grammar;

#[test]
fn n2_database_leading_two_part_qualifiers_require_corroboration_elsewhere_in_statement() {
    for engine in [
        culprit_portable_roster::engine_ids::MYSQL,
        culprit_portable_roster::engine_ids::CLICKHOUSE,
        culprit_portable_roster::engine_ids::SQLITE,
    ] {
        let grammar = grammar_of(&engine);
        // Uncorroborated leading qualifier (`prod_db`) is masked to `…`.
        assert_eq!(
            assert_sql_clean(&engine, "SELECT * FROM prod_db.orders", &["prod_db"]),
            "SELECT * FROM ….orders",
            "{engine:?}"
        );
        // Leading qualifier (`o`) also occurs as a 1-part name (`orders o`), so `o.id` is kept!
        assert_eq!(
            redact_sql_for_grammar("SELECT o.id FROM orders o", grammar),
            "SELECT o.id FROM orders o",
            "{engine:?}"
        );
        // Leading qualifier (`orders`) also occurs as the last part of a dotted name (`prod_db.orders`),
        // so `orders.id` is kept while `prod_db` is masked!
        assert_eq!(
            assert_sql_clean(&engine, "SELECT orders.id FROM prod_db.orders", &["prod_db"]),
            "SELECT orders.id FROM ….orders",
            "{engine:?}"
        );
        // Backtick-quoted matching bare identifier after unquoting.
        assert_eq!(
            assert_sql_clean(&engine, "SELECT `orders`.`id` FROM `prod_db`.`orders`", &["prod_db"]),
            "SELECT `orders`.`id` FROM ….`orders`",
            "{engine:?}"
        );
    }

    // SQLite built-in `main` and `temp` qualifiers are always kept under N2.
    let sqlite = grammar_of(&culprit_portable_roster::engine_ids::SQLITE);
    assert_eq!(redact_sql_for_grammar("SELECT * FROM main.orders", sqlite), "SELECT * FROM main.orders");
    assert_eq!(redact_sql_for_grammar("SELECT * FROM temp.orders", sqlite), "SELECT * FROM temp.orders");
    assert_eq!(
        assert_sql_clean(
            &culprit_portable_roster::engine_ids::SQLITE,
            "SELECT * FROM attached_vault.orders",
            &["attached_vault"]
        ),
        "SELECT * FROM ….orders"
    );

    // N3: PostgreSQL, YugabyteDB, and SQL Server two-part schema.object names are kept.
    for engine in [culprit_portable_roster::engine_ids::POSTGRES, culprit_portable_roster::engine_ids::YUGABYTE] {
        assert_eq!(
            redact_sql_for_grammar("SELECT * FROM public.orders", grammar_of(&engine)),
            "SELECT * FROM public.orders",
            "{engine:?}"
        );
    }
    assert_eq!(
        redact_sql_for_grammar("SELECT * FROM dbo.orders", grammar_of(&culprit_portable_roster::engine_ids::MSSQL)),
        "SELECT * FROM dbo.orders"
    );
}
