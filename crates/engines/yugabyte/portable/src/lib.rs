//! Portable YugabyteDB profile and dialect.

pub mod advice_fragments;
pub mod partitioned;
pub mod plan;
#[cfg(not(target_arch = "wasm32"))]
pub mod reports;

use culprit_model::EngineId;

mod dialect;
mod profile;

#[cfg(feature = "native-profile")]
pub use culprit_postgres_family_portable::BRIEF_RULES;
pub use culprit_postgres_family_portable::PARTITIONED_TABLE_KIND;
pub use dialect::{RESERVED_IDENTIFIERS, Yugabyte};
pub use profile::{PLAN_POLICY, PRIMARY_PRODUCT, PROFILE, session_target};

pub const ID: EngineId = EngineId::from_static("yugabyte");

/// Alternative names accepted by the connection CLI.
pub const ALIASES: &[&str] = &["yugabytedb", "ysql"];

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::dialect::Dialect;

    #[test]
    fn narrow_plan_policy_shares_the_owner_profile_facts() {
        assert_eq!(PLAN_POLICY.id().as_str(), "yugabyte");
        assert_eq!(PROFILE.id, &ID);
        assert!(std::ptr::eq(PLAN_POLICY.products(), PROFILE.products()));
        assert!(std::ptr::eq(PLAN_POLICY.grammar(), PROFILE.grammar()));
        assert_eq!(PLAN_POLICY.read_per_run_key(), PROFILE.reporting.statement_metrics.reads_label);
        assert_eq!(PLAN_POLICY.requires_sharding_for_index_catalog(), PROFILE.requires_sharding_for_index_catalog());
    }

    #[test]
    fn a_call_shows_its_procedure_and_hides_the_values_in_its_brackets() {
        for (sql, shown) in [
            ("CALL close_day()", "CALL close_day()"),
            ("CALL close_day(day.id, /* Ada */ 'Ada')", "CALL close_day(day.id, /* … */ '?')"),
            ("CALL /* Ada */ close_day(5, 'Ad", "CALL /* … */ close_day(?, …"),
            ("CALL app.close_day($1, 5, 'Ada')", "CALL app.close_day($1, ?, '?')"),
            (
                "call shop.app.close_day(p_day => DATE '2030-05-06', p_force => true, p_note => NULL)",
                "call shop.app.close_day(p_day => DATE '?', p_force => ?, p_note => ?)",
            ),
            (
                r#"CALL "App"."Close Day"(upper('ada'), $$late$$); CALL app.b(-1)"#,
                r#"CALL "App"."Close Day"(upper('?'), '?'); CALL app.b(-?)"#,
            ),
        ] {
            assert_eq!(culprit_model::sql::redact_sql_for_grammar(sql, PROFILE.grammar()), shown);
        }
    }

    #[test]
    fn a_definition_shows_its_name_and_hides_its_body() {
        for (sql, shown) in [
            (
                "CREATE OR REPLACE FUNCTION app.close_day(p text DEFAULT 'secret') RETURNS int AS $$ SELECT 7; $$ LANGUAGE sql",
                "CREATE OR REPLACE FUNCTION app.close_day …",
            ),
            (r#"CREATE PROCEDURE "Close Day"() LANGUAGE sql AS 'SELECT 7'"#, r#"CREATE PROCEDURE "Close Day" …"#),
            ("CREATE FUNCTION app.close_day(p text DEFAULT 'secr", "CREATE FUNCTION app.close_day …"),
            ("CREATE FUNCTION app.close_day /* secret */ () AS $$ SELECT 'secr", "CREATE FUNCTION app.close_day …"),
            ("ALTER FUNCTION app.close_day(int) SET app.key = 'secret'", "ALTER FUNCTION app.close_day …"),
            (
                "CREATE TRIGGER audit AFTER INSERT OR UPDATE OF total ON app.orders WHEN (new.id = 7) EXECUTE FUNCTION f('secret')",
                "CREATE TRIGGER audit AFTER INSERT OR UPDATE OF total ON app.orders …",
            ),
            (
                "CREATE CONSTRAINT TRIGGER audit AFTER DELETE ON orders EXECUTE FUNCTION f('secret')",
                "CREATE CONSTRAINT TRIGGER audit AFTER DELETE ON orders …",
            ),
            (
                "CREATE OR REPLACE VIEW app.open_orders AS SELECT id FROM app.orders WHERE state = 'secret'",
                "CREATE OR REPLACE VIEW app.open_orders AS SELECT id FROM app.orders WHERE state = '?'",
            ),
            (
                "DROP FUNCTION IF EXISTS app.close_day(int, text), f CASCADE",
                "DROP FUNCTION IF EXISTS app.close_day(int, text), f CASCADE",
            ),
            ("DROP TRIGGER audit ON app.orders", "DROP TRIGGER audit ON app.orders"),
            ("CREATE DATABASE shop", "CREATE DATABASE shop"),
            ("ALTER DATABASE shop SET app.key = 'secret'", "ALTER DATABASE shop …"),
            ("CREATE ROLE ada LOGIN PASSWORD 'secret'", "CREATE ROLE ada …"),
            (r#"ALTER USER "Ada" PASSWORD 'secret'"#, r#"ALTER USER "Ada" …"#),
            ("CREATE SCHEMA IF NOT EXISTS app AUTHORIZATION ada", "CREATE SCHEMA IF NOT EXISTS app …"),
            ("CREATE EXTENSION IF NOT EXISTS pg_trgm", "CREATE EXTENSION IF NOT EXISTS pg_trgm"),
            ("ALTER SERVER s OPTIONS (SET host 'secret')", "ALTER SERVER s …"),
            ("CREATE TABLESPACE ts LOCATION '/secret'", "CREATE TABLESPACE ts …"),
            ("ALTER SYSTEM SET app.key = 'secret'", "ALTER SYSTEM …"),
            ("DROP ROLE ada", "DROP ROLE ada"),
        ] {
            let redacted = culprit_model::sql::redact_sql_for_grammar(sql, PROFILE.grammar());
            assert_eq!(redacted, shown);
            assert_eq!(culprit_model::sql::redact_sql_for_grammar(&redacted, PROFILE.grammar()), shown);
        }
    }

    #[test]
    fn a_statement_about_a_transaction_keeps_its_keywords_and_hides_every_value() {
        for (sql, shown) in [
            ("COMMIT", "COMMIT"),
            ("commit work;", "COMMIT WORK;"),
            ("START TRANSACTION", "START TRANSACTION"),
            ("COMMIT AND CHAIN", "COMMIT AND CHAIN"),
            ("END", "END"),
            ("ABORT TRANSACTION", "ABORT TRANSACTION"),
            ("COMMIT PREPARED 'order-4711'", "COMMIT PREPARED …"),
            ("ROLLBACK PREPARED 'order-4711'", "ROLLBACK PREPARED …"),
            ("PREPARE TRANSACTION 'order-4711'", "PREPARE TRANSACTION …"),
            ("SAVEPOINT order_4711", "SAVEPOINT …"),
            ("ROLLBACK TO SAVEPOINT order_4711", "ROLLBACK TO SAVEPOINT …"),
            ("RELEASE SAVEPOINT order_4711", "RELEASE SAVEPOINT …"),
            ("COMMIT /* secret */ WORK", "COMMIT WORK …"),
            (
                "BEGIN; SET LOCAL app.tenant = 'secret'; UPDATE t SET n = 4711; COMMIT",
                "BEGIN; SET …; UPDATE t SET n = ?; COMMIT",
            ),
            (
                "SELECT CASE WHEN n = 4711 THEN a ELSE b END FROM t; END TRANSACTION",
                "SELECT CASE WHEN n = ? THEN a ELSE b END FROM t; END TRANSACTION",
            ),
        ] {
            let redacted = culprit_model::sql::redact_sql_for_grammar(sql, PROFILE.grammar());
            assert_eq!(redacted, shown);
            assert_eq!(culprit_model::sql::redact_sql_for_grammar(&redacted, PROFILE.grammar()), shown);
        }
    }

    #[test]
    fn ysql_identifier_vocabulary_and_aliases_preserve_engine_identity() {
        assert!(RESERVED_IDENTIFIERS.windows(2).all(|pair| pair[0] < pair[1]));
        assert_eq!(Yugabyte.quote("nonconcurrently").unwrap(), "\"nonconcurrently\"");
        assert_eq!(Yugabyte.quote("system_user").unwrap(), "system_user");
        assert_eq!(ALIASES, &["yugabytedb", "ysql"]);
        assert_eq!(PROFILE.product("YugabyteDB 2026.1").unwrap().id, "yugabyte");
    }

    #[test]
    fn ysql_session_targets_require_node_pid_and_generation() {
        let node = "3d2d9e10-555b-4ae2-a683-a8402505e416";
        for started in ["2026-10-23T21:00:00.123456Z", "2026-10-23T21:00:00+03:00", "2026-10-23 21:00:00.123456+00"] {
            let session = format!("{node}/42/{started}");
            assert!(PROFILE.validate_session_id(&session).is_ok());
            let (parsed, pid, at) = session_target(&session).unwrap();
            assert_eq!(parsed, node.replace('-', ""));
            assert_eq!(pid, 42);
            assert_eq!(at, started);
            assert!(Yugabyte.end_session_advice(&session).is_some());
        }
        for session in [
            "42".to_string(),
            format!("{node}/0/2026-10-23T21:00:00Z"),
            format!("{node}/-1/2026-10-23T21:00:00Z"),
            format!("{node}/2147483648/2026-10-23T21:00:00Z"),
            format!("{node}/42/2026-02-31T21:00:00Z"),
            format!("{node}/42/2026-10-23T21:00:00Z/extra"),
            format!("{node}/42/2026-10-23T21:00:00Z'; SELECT 1;--"),
            "x/42/2026-10-23T21:00:00Z".into(),
            "x/".repeat(1000),
        ] {
            assert!(PROFILE.validate_session_id(&session).is_err(), "{session}");
            assert!(Yugabyte.end_session_advice(&session).is_none());
        }
    }
}
