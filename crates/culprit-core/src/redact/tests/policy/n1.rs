//! Rule N1 failing-first corpus: dotted names of 3+ parts keep the last two behind one `…`; empty parts keep only last.

use super::{assert_sql_clean, grammar_of};
use crate::redact::redact_sql_for_grammar;

#[test]
fn n1_three_plus_part_names_keep_last_two_and_empty_parts_keep_only_last() {
    let mssql = crate::engine_ids::MSSQL;
    assert_eq!(
        assert_sql_clean(&mssql, "SELECT * FROM prod_srv.prod_db.dbo.orders", &["prod_srv", "prod_db"]),
        "SELECT * FROM ….dbo.orders"
    );
    assert_eq!(
        assert_sql_clean(&mssql, "SELECT * FROM [prod_srv].[prod_db].[dbo].[orders]", &["prod_srv", "prod_db"]),
        "SELECT * FROM ….[dbo].[orders]"
    );
    assert_eq!(
        assert_sql_clean(&mssql, "SELECT * FROM prod_srv..dbo.orders", &["prod_srv", "dbo"]),
        "SELECT * FROM ….orders"
    );
    assert_eq!(assert_sql_clean(&mssql, "SELECT * FROM db..t", &["db"]), "SELECT * FROM ….t");
    // Second pass passes `…` through unchanged (idempotent).
    assert_eq!(redact_sql_for_grammar("SELECT * FROM ….dbo.orders", grammar_of(&mssql)), "SELECT * FROM ….dbo.orders");

    for engine in [crate::engine_ids::POSTGRES, crate::engine_ids::YUGABYTE] {
        assert_eq!(
            assert_sql_clean(&engine, "SELECT * FROM prod_db.public.orders", &["prod_db"]),
            "SELECT * FROM ….public.orders",
            "{engine:?}"
        );
        assert_eq!(
            assert_sql_clean(&engine, r#"SELECT * FROM "prod_db"."public"."orders""#, &["prod_db"]),
            r#"SELECT * FROM …."public"."orders""#,
            "{engine:?}"
        );
    }

    assert_eq!(
        assert_sql_clean(&crate::engine_ids::MYSQL, "SELECT `shop`.`orders`.`id` FROM orders", &["shop"]),
        "SELECT ….`orders`.`id` FROM orders"
    );

    for engine in super::all_engines() {
        assert_eq!(
            assert_sql_clean(&engine, "SELECT prod_db.orders.* FROM orders", &["prod_db"]),
            "SELECT ….orders.* FROM orders",
            "{engine:?}"
        );
        // R42a-H2: empty parts before `*` (`secret_db...*`, `secret_db..*`, `secret_db....*`) keep only `*`.
        for sql in [
            "SELECT secret_db...* FROM orders",
            "SELECT secret_db..* FROM orders",
            "SELECT secret_db....* FROM orders",
            "SELECT secret_srv.secret_db..* FROM orders",
        ] {
            assert_eq!(
                assert_sql_clean(&engine, sql, &["secret_db", "secret_srv"]),
                "SELECT ….* FROM orders",
                "{engine:?} on {sql}"
            );
        }
    }
}
