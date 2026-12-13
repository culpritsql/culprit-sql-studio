//! Rule S3 failing-first corpus: comments and optimizer hints are never kept.

use super::{all_engines, assert_sql_clean, grammar_of};
use culprit_model::sql::redact_sql_for_grammar;

#[test]
fn s3_masks_all_comments_hints_and_culprit_marker() {
    for engine in all_engines() {
        let grammar = grammar_of(&engine);
        assert_eq!(
            assert_sql_clean(
                &engine,
                "SELECT /*+ INDEX(alice@secretcorp.invalid) */ /*+ QB_NAME(secret) */ /*+ MAX_EXECUTION_TIME(SECRET) */ 1",
                &["INDEX", "alice", "secretcorp", "QB_NAME", "secret", "MAX_EXECUTION_TIME", "SECRET"],
            ),
            "SELECT /* … */ /* … */ /* … */ ?",
            "{engine:?}"
        );
        assert_eq!(
            assert_sql_clean(
                &engine,
                "SELECT /*+ BKA(user_ssn_999, @bearer_xyz) */ 1",
                &["BKA", "user_ssn_999", "bearer_xyz"]
            ),
            "SELECT /* … */ ?",
            "{engine:?}"
        );
        assert_eq!(
            assert_sql_clean(&engine, "SELECT /*+ INDEX(\n  alice@secretcorp.invalid\n) */ 1", &["alice", "INDEX"]),
            "SELECT /* … */ ?",
            "{engine:?}"
        );
        assert_eq!(
            assert_sql_clean(&engine, "SELECT /*+ NO_INDEX(o) */ 1", &["NO_INDEX"]),
            "SELECT /* … */ ?",
            "{engine:?}"
        );
        assert_eq!(
            assert_sql_clean(&engine, "SELECT /* secret */ 1 -- secret\nFROM t", &["secret"]),
            "SELECT /* … */ ? -- …\nFROM t",
            "{engine:?}"
        );
        assert_eq!(redact_sql_for_grammar("SELECT/*c*/1", grammar), "SELECT/* … */?", "{engine:?}");
        assert_eq!(redact_sql_for_grammar("SELECT 1-/**/-2", grammar), "SELECT ?-/* … */-?", "{engine:?}");
        assert_eq!(assert_sql_clean(&engine, "SELECT /* culprit */ 1", &["culprit"]), "SELECT /* … */ ?", "{engine:?}");
    }

    for engine in [culprit_portable_roster::engine_ids::MYSQL, culprit_portable_roster::engine_ids::CLICKHOUSE] {
        assert_eq!(
            assert_sql_clean(&engine, "SELECT 1 # secret\nFROM t", &["secret"]),
            "SELECT ? # …\nFROM t",
            "{engine:?}"
        );
    }
    assert_sql_clean(
        &culprit_portable_roster::engine_ids::CLICKHOUSE,
        "SELECT 1 #secret_no_space\nFROM t",
        &["secret_no_space"],
    );
    assert_eq!(
        assert_sql_clean(&culprit_portable_roster::engine_ids::CLICKHOUSE, "SELECT 1 // secret\nFROM t", &["secret"]),
        "SELECT ? // …\nFROM t"
    );

    // MySQL executable comments: identical raw & SQL end masks to /* … */; divergence triggers S8.
    assert_eq!(
        assert_sql_clean(&culprit_portable_roster::engine_ids::MYSQL, "SELECT /*!50000 1 */ FROM t", &["50000"]),
        "SELECT /* … */ FROM t"
    );
    assert_eq!(
        assert_sql_clean(
            &culprit_portable_roster::engine_ids::MYSQL,
            "SELECT /*!50000 '*/' ; SELECT 'SECRET' -- */ 1",
            &["SECRET"]
        ),
        "SELECT …"
    );

    // Nested comments on nesting grammars; apparent inner opener withheld on non-nesting grammars.
    for engine in [
        culprit_portable_roster::engine_ids::POSTGRES,
        culprit_portable_roster::engine_ids::YUGABYTE,
        culprit_portable_roster::engine_ids::MSSQL,
        culprit_portable_roster::engine_ids::CLICKHOUSE,
    ] {
        assert_eq!(
            assert_sql_clean(
                &engine,
                "SELECT /* outer /* inner */ still_secret */ 1",
                &["outer", "inner", "still_secret"]
            ),
            "SELECT /* … */ ?",
            "{engine:?}"
        );
    }
    for engine in [culprit_portable_roster::engine_ids::MYSQL, culprit_portable_roster::engine_ids::SQLITE] {
        assert_eq!(assert_sql_clean(&engine, "SELECT /*/*/ 'SECRET'", &["SECRET"]), "SELECT …", "{engine:?}");
    }
}
