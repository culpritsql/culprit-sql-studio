use culprit_model::sql::same_predicate;

#[test]
fn identifier_case_follows_syntax_and_keywords_still_fold() {
    let roster = culprit_portable_roster::builtin_roster();
    let clickhouse_grammar =
        crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::CLICKHOUSE).grammar();
    for (engine, same_identifier) in [
        (culprit_portable_roster::engine_ids::POSTGRES, true),
        (culprit_portable_roster::engine_ids::SQLITE, true),
        (culprit_portable_roster::engine_ids::MYSQL, true),
        (culprit_portable_roster::engine_ids::MSSQL, false),
        (culprit_portable_roster::engine_ids::CLICKHOUSE, false),
    ] {
        assert_eq!(
            same_predicate(
                crate::test_support::engine(&roster, &engine).grammar(),
                "Tag IS NOT NULL",
                "tag is not null"
            ),
            same_identifier,
            "{engine:?}"
        );
        assert!(same_predicate(
            crate::test_support::engine(&roster, &engine).grammar(),
            "Tag > 1 AND Enabled IS NOT NULL",
            "Tag > 1 and Enabled is not null"
        ));
    }
    assert!(!same_predicate(
        crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar(),
        "Tag = 1 AND [Enabled] = 1",
        "tag = 1 AND [Enabled] = 1"
    ));
    assert!(same_predicate(
        crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::SQLITE).grammar(),
        "amount IS NOT NULL",
        "AMOUNT is not null"
    ));
    assert!(!same_predicate(
        crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MYSQL).grammar(),
        "Orders.Tag = 1",
        "orders.Tag = 1"
    ));
    assert!(!same_predicate(clickhouse_grammar, "tag = AND", "tag = and"));
    assert!(!same_predicate(clickhouse_grammar, "tag = and(1, 0)", "tag = AND(1, 0)"));
}

#[test]
fn spelling_changes_keep_literals_and_inner_grouping_exact() {
    let roster = culprit_portable_roster::builtin_roster();
    let sqlite_grammar = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::SQLITE).grammar();
    assert!(same_predicate(sqlite_grammar, "amount>1", " (( AMOUNT /* note */ > -- note\n 1 )) "));
    assert!(same_predicate(
        crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar(),
        "[Tag] = N'A'",
        "(([Tag]=N'A'))"
    ));
    assert!(!same_predicate(sqlite_grammar, "\"Tag\" = 'A'", "\"tag\" = 'A'"));
    assert!(!same_predicate(sqlite_grammar, "a AND b", "(a) AND b"));
}

#[test]
fn ambiguous_boundaries_and_comments_require_exact_text() {
    let roster = culprit_portable_roster::builtin_roster();
    for (engine, a, b) in [
        (culprit_portable_roster::engine_ids::POSTGRES, "tag = 'a'\n'b'", "tag = 'a' 'b'"),
        (culprit_portable_roster::engine_ids::POSTGRES, "a * -b", "a *- b"),
        (culprit_portable_roster::engine_ids::POSTGRES, "tag = e'a\\nb'", "tag=e 'a\\nb'"),
        (culprit_portable_roster::engine_ids::SQLITE, "amount > 1 /* nested /* comment */ + 1 */", "amount > 1"),
        (culprit_portable_roster::engine_ids::SQLITE, "amount > 1 -- note\rAND b", "amount > 1 AND b"),
        (culprit_portable_roster::engine_ids::MYSQL, "a > 1 /*! AND b */", "a > 1"),
        (culprit_portable_roster::engine_ids::MYSQL, "a > 1 /*m! AND b */", "a > 1"),
    ] {
        assert!(!same_predicate(crate::test_support::engine(&roster, &engine).grammar(), a, b), "{a:?} and {b:?}");
    }
}
