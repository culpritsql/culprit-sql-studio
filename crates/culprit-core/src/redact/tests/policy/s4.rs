//! Rule S4 failing-first corpus: declared parameter markers only; `@` is not word continuation.

use super::{all_engines, assert_sql_clean, grammar_of};
use culprit_model::sql::redact_sql_for_grammar;

#[test]
fn s4_gates_parameter_markers_per_grammar_and_blocks_numeric_or_attached_sigils() {
    for engine in [
        culprit_portable_roster::engine_ids::POSTGRES,
        culprit_portable_roster::engine_ids::YUGABYTE,
        culprit_portable_roster::engine_ids::CLICKHOUSE,
        culprit_portable_roster::engine_ids::SQLITE,
    ] {
        assert_eq!(
            redact_sql_for_grammar("SELECT * FROM t WHERE a = ? AND b = $1 AND c = $65535", grammar_of(&engine)),
            "SELECT * FROM t WHERE a = ? AND b = $1 AND c = $65535",
            "{engine:?}"
        );
    }
    for engine in [culprit_portable_roster::engine_ids::MYSQL, culprit_portable_roster::engine_ids::MSSQL] {
        assert_eq!(
            assert_sql_clean(&engine, "SELECT * FROM t WHERE a = $1", &["$1"]),
            "SELECT * FROM t WHERE a = ?",
            "{engine:?}"
        );
    }

    for engine in all_engines() {
        assert_eq!(
            assert_sql_clean(
                &engine,
                "SELECT * FROM t WHERE a = $0 OR b = $65536 OR c = $987654321 OR d = $1,234.56",
                &["$0", "65536", "987654321", "234.56"],
            ),
            "SELECT * FROM t WHERE a = ? OR b = ? OR c = ? OR d = ?",
            "{engine:?}"
        );
        assert_eq!(
            assert_sql_clean(&engine, "SELECT 1:987654321 FROM orders", &["987654321"]),
            "SELECT ?:? FROM orders",
            "{engine:?}"
        );
        if !grammar_of(&engine).accept_bracket_identifiers {
            assert_eq!(
                assert_sql_clean(&engine, "SELECT arr[1:987654321] FROM orders", &["987654321"]),
                "SELECT arr[?:?] FROM orders",
                "{engine:?}"
            );
        }
        assert_eq!(
            assert_sql_clean(
                &engine,
                "SELECT @987654321, :987654321, @@123 FROM t",
                &["987654321", "123", "@987654321", ":987654321"]
            ),
            "SELECT ?, ?, ? FROM t",
            "{engine:?}"
        );
        assert_sql_clean(
            &engine,
            "SELECT alice@secretcorp.invalid, user:secret_pass, 2001:db8:cafe:babe::1 FROM t",
            &["@secretcorp", ":secret_pass", ":cafe", ":babe", "2001"],
        );
        // R42a-L1: chained `@@@` sigil runs must mask the whole run, never emit `@` + `@@secret`.
        assert_eq!(
            assert_sql_clean(&engine, "SELECT @@@secret FROM t", &["secret", "@@secret"]),
            "SELECT ? FROM t",
            "{engine:?}"
        );
    }

    for engine in [
        culprit_portable_roster::engine_ids::MSSQL,
        culprit_portable_roster::engine_ids::MYSQL,
        culprit_portable_roster::engine_ids::SQLITE,
    ] {
        assert_eq!(
            redact_sql_for_grammar("SELECT @P1, @@ROWCOUNT FROM t", grammar_of(&engine)),
            "SELECT @P1, @@ROWCOUNT FROM t",
            "{engine:?}"
        );
    }
    for engine in [
        culprit_portable_roster::engine_ids::POSTGRES,
        culprit_portable_roster::engine_ids::YUGABYTE,
        culprit_portable_roster::engine_ids::CLICKHOUSE,
    ] {
        assert_sql_clean(&engine, "SELECT @secret_host FROM t", &["@secret_host"]);
    }

    // `:name` is kept ONLY on SQLite.
    assert_eq!(
        redact_sql_for_grammar("SELECT :tenant_id FROM t", grammar_of(&culprit_portable_roster::engine_ids::SQLITE)),
        "SELECT :tenant_id FROM t"
    );
    for engine in [
        culprit_portable_roster::engine_ids::POSTGRES,
        culprit_portable_roster::engine_ids::YUGABYTE,
        culprit_portable_roster::engine_ids::MYSQL,
        culprit_portable_roster::engine_ids::MSSQL,
        culprit_portable_roster::engine_ids::CLICKHOUSE,
    ] {
        assert_sql_clean(&engine, "SELECT :tenant_id FROM t", &[":tenant_id"]);
    }

    // PostgreSQL/Yugabyte `::` cast and `?` / `??` / `?|` JSONB operators stay intact.
    for engine in [culprit_portable_roster::engine_ids::POSTGRES, culprit_portable_roster::engine_ids::YUGABYTE] {
        assert_eq!(
            assert_sql_clean(
                &engine,
                "SELECT x::text, data ? 'k', data ?? 'k', data ?| array['a'] FROM t",
                &["'k'", "'a'"]
            ),
            "SELECT x::text, data ? '?', data ?? '?', data ?| array['?'] FROM t",
            "{engine:?}"
        );
    }

    // Policy S4: SQLite `?N` is masked to `?`.
    assert_eq!(
        assert_sql_clean(
            &culprit_portable_roster::engine_ids::SQLITE,
            "SELECT ?1, ?987654321 FROM t",
            &["?1", "987654321"]
        ),
        "SELECT ?, ? FROM t"
    );
}
