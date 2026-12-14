use super::fixture_engine;
use crate as culprit_portable_roster;
use culprit_model::EngineId;
use culprit_model::error_detail::StatementProblem;
use culprit_model::sql::{
    ProseSource, fingerprint::fingerprint_for_grammar, redact_prose_for_grammar, redact_sql_for_grammar,
};
use culprit_model::sql::{
    TablePreviewOptions, check_for_grammar, creates_index_for_grammar, creates_unfiltered_index_for_grammar,
    cte_write_target_for_grammar, extract_call_site, has_limit_for_grammar, isolated_counter_update_for_grammar,
    lexer::{LexError, block_comments_in_prefix_for_grammar, clean_identifier, unquote_identifier},
    limit_count_for_grammar, offset_count_for_grammar, read_only_statement_for_grammar, reads_only_for_grammar,
    same_predicate, single_statement_for_grammar, statement_spans, table_aliases_for_grammar,
    table_preview_sql_for_grammar, tables_in_for_grammar,
};
#[cfg(feature = "native-profile")]
use culprit_mssql_portable::mssql_statement_keywords;

#[test]
fn lexical_limits_are_in_bytes_and_apply_before_any_mode_yields_a_token() {
    use culprit_model::sql::lexer::{MAX_SQL_BYTES, lex_with_spans, readings_for_grammar};

    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    let engine = fixture_engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES);
    let grammar = engine.grammar();
    let prefix = "SELECT '界'";
    let mut statement = format!("{prefix}{}", " ".repeat(MAX_SQL_BYTES - prefix.len()));
    assert_eq!(single_statement_for_grammar(&statement, grammar).unwrap(), prefix);
    statement.push(' ');
    assert!(matches!(readings_for_grammar(&statement, grammar), Err(LexError::InputTooLarge)));
    let check = check_for_grammar(&statement, engine);
    assert!(!check.reads_only);
    assert_eq!(check.problem_kind, Some(StatementProblem::Lexical(LexError::InputTooLarge)));
    let mut tokens = Vec::new();
    let mut observed = false;
    let result =
        lex_with_spans(&statement, grammar, grammar.modes[0], &mut tokens, &mut |_| {}, &mut |_| {}, &mut |_| {
            observed = true
        });
    assert_eq!(result, Err(LexError::InputTooLarge));
    assert!(tokens.is_empty() && !observed);
}

#[test]
fn statement_problem_facts_do_not_depend_on_the_language() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    let postgres = fixture_engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES);
    for language in culprit_model::i18n::languages() {
        culprit_model::i18n::scope(&language.code, || {
            let unclosed = check_for_grammar("SELECT 'unfinished", postgres);
            assert_eq!(unclosed.problem_kind, Some(StatementProblem::Lexical(LexError::UnclosedQuote)));
            assert!(unclosed.problem_kind.unwrap().is_unclosed());
            assert_eq!(
                check_for_grammar("SELECT 1; SELECT 2", postgres).problem_kind,
                Some(StatementProblem::Multiple)
            );
            assert_eq!(check_for_grammar("-- only a comment", postgres).problem_kind, Some(StatementProblem::Empty));
            assert_eq!(check_for_grammar("SELECT 1", postgres).problem_kind, None);
        });
    }
}

#[test]
fn foreign_key_coverage_cannot_come_from_a_filtered_or_mixed_script() {
    let roster = culprit_portable_roster::builtin_roster();
    for engine in [
        culprit_portable_roster::engine_ids::MSSQL,
        culprit_portable_roster::engine_ids::POSTGRES,
        culprit_portable_roster::engine_ids::MYSQL,
        culprit_portable_roster::engine_ids::SQLITE,
    ] {
        for sql in [
            "CREATE INDEX ix_orders ON shop.orders (state)",
            "/* WHERE state = 1 */ CREATE INDEX ix_orders ON shop.orders (state)",
        ] {
            assert!(
                creates_unfiltered_index_for_grammar(sql, fixture_engine(&roster, &engine).grammar()),
                "{engine:?}: {sql}"
            );
        }
        for sql in [
            "",
            "-- CREATE INDEX ix_orders ON shop.orders (state)",
            "CREATE INDEX ix_orders ON shop.orders (state)\nWHERE state = 1",
            "CREATE INDEX ix_orders ON shop.orders (state) /* filter */ WHERE state IS NOT NULL",
            "CREATE INDEX ix_orders ON shop.orders (state); CREATE INDEX ix_other ON shop.orders (region) WHERE region IS NOT NULL",
            "CREATE INDEX ix_orders ON shop.orders (state); SELECT 1",
            "CREATE INDEX ix_orders ON shop.orders (state); CREATE TABLE other (id int)",
        ] {
            assert!(
                !creates_unfiltered_index_for_grammar(sql, fixture_engine(&roster, &engine).grammar()),
                "{engine:?}: {sql}"
            );
        }
    }
    assert!(creates_unfiltered_index_for_grammar(
        "CREATE INDEX [where] ON [shop].[orders] ([where])",
        fixture_engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar()
    ));
    assert!(creates_unfiltered_index_for_grammar(
        "CREATE INDEX \"where\" ON shop.orders (\"where\")",
        fixture_engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES).grammar()
    ));
    assert!(creates_unfiltered_index_for_grammar(
        "CREATE INDEX `where` ON shop.orders (`where`)",
        fixture_engine(&roster, &culprit_portable_roster::engine_ids::MYSQL).grammar()
    ));
}

#[test]
fn literal_offsets_do_not_accept_expressions_identifiers_or_nested_queries() {
    let roster = culprit_portable_roster::builtin_roster();
    for fixture_owner in roster.engines() {
        let engine = fixture_owner.id();
        assert_eq!(
            offset_count_for_grammar(
                "SELECT * FROM t OFFSET 12000 ROWS FETCH NEXT 10 ROWS ONLY",
                fixture_owner.grammar()
            ),
            Some(12000.0)
        );
        for sql in [
            "SELECT 'OFFSET 12000' FROM t",
            "SELECT * FROM (SELECT * FROM t OFFSET 12000) q",
            "SELECT * FROM t OFFSET 12000 + 1",
            "SELECT * FROM t OFFSET :offset",
            "SELECT * FROM t /* OFFSET 12000 */",
            "SELECT * FROM t OFFSET 12000.5",
        ] {
            assert_eq!(offset_count_for_grammar(sql, fixture_owner.grammar()), None, "{engine}: {sql}");
        }
    }
    assert_eq!(
        offset_count_for_grammar(
            "SELECT * FROM t LIMIT 12000,20",
            fixture_engine(&roster, &culprit_portable_roster::engine_ids::MYSQL).grammar()
        ),
        Some(12000.0)
    );
    assert_eq!(
        offset_count_for_grammar(
            "SELECT * FROM t LIMIT 12000,20",
            fixture_engine(&roster, &culprit_portable_roster::engine_ids::SQLITE).grammar()
        ),
        Some(12000.0)
    );
}

#[test]
fn a_limit_says_its_count_where_the_text_writes_it() {
    let roster = culprit_portable_roster::builtin_roster();
    let mysql_grammar = fixture_engine(&roster, &culprit_portable_roster::engine_ids::MYSQL).grammar();
    assert_eq!(
        limit_count_for_grammar("SELECT * FROM orders WHERE promo_code = 'X' LIMIT 50", mysql_grammar),
        Some(50.0)
    );
    assert_eq!(limit_count_for_grammar("SELECT * FROM orders LIMIT 10, 50", mysql_grammar), Some(50.0));
    assert_eq!(
        limit_count_for_grammar(
            "select * from orders limit 50 offset 10",
            fixture_engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES).grammar()
        ),
        Some(50.0)
    );
    assert_eq!(limit_count_for_grammar("SELECT * FROM `orders` WHERE `promo_code` = ? LIMIT ?", mysql_grammar), None);
    assert!(has_limit_for_grammar("SELECT * FROM `orders` WHERE `promo_code` = ? LIMIT ?", mysql_grammar));
    assert_eq!(limit_count_for_grammar("SELECT rate_limit FROM plans", mysql_grammar), None);
    assert!(!has_limit_for_grammar("SELECT rate_limit, limit_x FROM plans", mysql_grammar));
    // A LIMIT inside a string or a comment, or a subquery's, isn't the statement's: a number written there is data.
    assert_eq!(limit_count_for_grammar("SELECT * FROM notes WHERE body = 'LIMIT 4242'", mysql_grammar), None);
    assert_eq!(limit_count_for_grammar("SELECT * FROM notes LIMIT 5 /* LIMIT 4242 */", mysql_grammar), Some(5.0));
    assert_eq!(limit_count_for_grammar("SELECT * FROM notes LIMIT 5 -- x, 4242", mysql_grammar), Some(5.0));
    assert_eq!(limit_count_for_grammar("SELECT * FROM t WHERE id IN (SELECT id FROM u LIMIT 7)", mysql_grammar), None);
    assert_eq!(
        limit_count_for_grammar("SELECT * FROM notes LIMIT /* 4242 */ 5", mysql_grammar),
        None,
        "only a count right after it"
    );
    assert_eq!(
        limit_count_for_grammar("SELECT * FROM notes LIMIT 99999999999", mysql_grammar),
        None,
        "not a page size"
    );
    assert_eq!(
        limit_count_for_grammar("SELECT * FROM notes LIMIT 'x", mysql_grammar),
        None,
        "text the lexer can't read"
    );
}

#[test]
fn a_cte_update_and_its_set_clause_are_one_statement() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let one = |text: &str| {
        single_statement_for_grammar(
            text,
            fixture_engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar(),
        )
        .is_ok()
    };
    // A queue claim: take rows other sessions aren't holding, mark them, return them.
    assert!(one("WITH due AS (SELECT TOP (50) id, next_attempt_at FROM q WITH (UPDLOCK, READPAST, ROWLOCK) \
         WHERE status = 'pending' ORDER BY next_attempt_at) \
         UPDATE due SET next_attempt_at = SYSUTCDATETIME() OUTPUT inserted.id"));
    assert!(one("WITH c AS (SELECT id FROM t) MERGE t USING c ON t.id = c.id WHEN MATCHED THEN UPDATE SET x = 1;"));
    assert!(one("MERGE t USING s ON t.id = s.id WHEN MATCHED AND s.gone = 1 THEN UPDATE SET t.x = 0 \
         WHEN MATCHED THEN UPDATE SET t.x = s.x;"));
    // Only the SET of an UPDATE is a clause: any other SET is another statement.
    assert!(!one("WITH c AS (SELECT 1 AS a) SELECT a FROM c SET NOCOUNT ON"));
    assert!(!one("WITH c AS (SELECT 1 AS a) UPDATE t SET x = 1 SET NOCOUNT ON"));
    assert!(!one("UPDATE t SET x = 1 SET NOCOUNT ON"));
    assert!(one("UPDATE t SET x = (SELECT 1), y = 2 WHERE id = 3"));
}

#[test]
fn a_tsql_if_and_its_body_are_one_statement() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let one = |text: &str| {
        single_statement_for_grammar(
            text,
            fixture_engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar(),
        )
        .is_ok()
    };
    assert!(one(
        "IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = 'reader') CREATE USER [reader] FROM EXTERNAL PROVIDER;"
    ));
    assert!(one("IF OBJECT_ID('dbo.t') IS NULL CREATE TABLE dbo.t (id int)"));
    assert!(one("IF EXISTS (SELECT 1 FROM a) INSERT INTO b SELECT * FROM a"));
    assert!(!one("IF 1 = 1 SELECT 1 SELECT 2"));
    assert!(!one("IF 1 = 1 BEGIN SELECT 1 SELECT 2 END"));
    assert!(!one("IF 1 = 1 SELECT 1 ELSE DELETE FROM t"));
    // Nesting is capped: a deep chain is refused at once instead of recursing without end.
    assert!(one(&format!("{}SELECT 1", "IF 1 = 1 ".repeat(8))));
    assert!(!one(&format!("{}SELECT 1", "IF 1 = 1 ".repeat(9))));
    assert!(!one(&format!("{}SELECT 1", "IF 1 = 1 ".repeat(200_000))));
}

#[test]
fn tables_a_statement_touches() {
    let roster = culprit_portable_roster::builtin_roster();
    let postgres_grammar = fixture_engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES).grammar();
    let mssql_grammar = fixture_engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar();
    assert_eq!(
        tables_in_for_grammar(
            "SELECT * FROM public.orders o JOIN customers c ON c.id = o.customer_id WHERE o.status = $1",
            postgres_grammar
        ),
        vec!["public.orders", "customers"]
    );
    assert_eq!(
        tables_in_for_grammar("select a from [dbo].[Order Lines] l, dbo.Items AS i with (nolock)", mssql_grammar),
        vec!["dbo.order lines", "dbo.items"]
    );
    assert_eq!(
        tables_in_for_grammar(
            "INSERT INTO shop.events (a, b) SELECT a, b FROM `staging`.`events`",
            fixture_engine(&roster, &culprit_portable_roster::engine_ids::MYSQL).grammar()
        ),
        vec!["shop.events", "staging.events"]
    );
    assert_eq!(
        tables_in_for_grammar(
            "SELECT * FROM generate_series(1, 3) g JOIN LATERAL (SELECT 1) x ON true",
            postgres_grammar
        ),
        Vec::<String>::new()
    );
    assert_eq!(
        tables_in_for_grammar("UPDATE ONLY accounts SET n = n + 1 WHERE id = $1", postgres_grammar),
        vec!["accounts"]
    );
    assert_eq!(tables_in_for_grammar("SELECT 1 FROM db.dbo.t", mssql_grammar), vec!["dbo.t"]);
    assert_eq!(tables_in_for_grammar("INSERT dbo.hot (v) VALUES (@i)", mssql_grammar), vec!["dbo.hot"]);
    assert_eq!(tables_in_for_grammar("DELETE FROM jobs WHERE id = $1", postgres_grammar), vec!["jobs"]);
    assert!(tables_in_for_grammar("SELECT 'unterminated FROM x", postgres_grammar).is_empty());
}

#[test]
fn relation_inspection_keeps_unambiguous_quoted_names() {
    let roster = culprit_portable_roster::builtin_roster();
    for (engine, sql, table, alias) in [
        (culprit_portable_roster::engine_ids::CLICKHOUSE, r#"SELECT * FROM "sample" AS "label""#, "sample", "label"),
        (
            culprit_portable_roster::engine_ids::POSTGRES,
            r#"SELECT * FROM "sample\name" AS "label\name""#,
            r"sample\name",
            r"label\name",
        ),
    ] {
        assert_eq!(tables_in_for_grammar(sql, fixture_engine(&roster, &engine).grammar()), [table]);
        assert_eq!(
            table_aliases_for_grammar(sql, fixture_engine(&roster, &engine).grammar()),
            [(alias.to_owned(), table.to_owned())]
        );
    }
}

#[test]
fn relation_inspection_omits_escaped_table_components() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::CLICKHOUSE]).unwrap();
    let clickhouse_grammar = fixture_engine(&roster, &culprit_portable_roster::engine_ids::CLICKHOUSE).grammar();
    let queries = [
        r#"SELECT * FROM "sample\"name" AS label"#,
        r#"SELECT * FROM "sample\"schema".items AS label"#,
        r#"SELECT * FROM db."sample\"name" AS label"#,
        r#"SELECT * FROM "sample\"db".db.items AS label"#,
        r"SELECT * FROM `sample\`name` AS label",
        r#"SELECT * FROM db."sample\"name" AS label, items AS kept"#,
    ];
    let actual = queries.map(|sql| {
        (tables_in_for_grammar(sql, clickhouse_grammar), table_aliases_for_grammar(sql, clickhouse_grammar))
    });
    let mut expected = std::array::from_fn(|_| (Vec::new(), Vec::new()));
    expected[5] = (vec!["items".to_owned()], vec![("kept".to_owned(), "items".to_owned())]);
    assert_eq!(actual, expected);
}

#[test]
fn relation_inspection_keeps_the_table_without_its_escaped_alias() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::CLICKHOUSE]).unwrap();
    let clickhouse_grammar = fixture_engine(&roster, &culprit_portable_roster::engine_ids::CLICKHOUSE).grammar();
    let queries = [
        r#"SELECT * FROM items AS "sample\"alias""#,
        r"SELECT * FROM items AS `sample\`alias`",
        r#"SELECT * FROM items AS "sample""alias""#,
    ];
    let actual = queries.map(|sql| {
        (tables_in_for_grammar(sql, clickhouse_grammar), table_aliases_for_grammar(sql, clickhouse_grammar))
    });
    assert_eq!(actual, std::array::from_fn(|_| (vec!["items".to_owned()], Vec::new())));
}

const ALL: [EngineId; 3] = [
    culprit_portable_roster::engine_ids::MSSQL,
    culprit_portable_roster::engine_ids::POSTGRES,
    culprit_portable_roster::engine_ids::MYSQL,
];

#[test]
fn one_statement_with_trailing_noise_is_fine() {
    let roster = culprit_portable_roster::builtin_roster();
    for engine in ALL {
        assert_eq!(
            single_statement_for_grammar("  SELECT 1 ;; ", fixture_engine(&roster, &engine).grammar()).unwrap(),
            "SELECT 1"
        );
        assert_eq!(
            single_statement_for_grammar("SELECT 1; -- done\n", fixture_engine(&roster, &engine).grammar()).unwrap(),
            "SELECT 1"
        );
        assert_eq!(
            single_statement_for_grammar("SELECT 'a;b' AS x", fixture_engine(&roster, &engine).grammar()).unwrap(),
            "SELECT 'a;b' AS x"
        );
        assert_eq!(
            single_statement_for_grammar("SELECT 1 /* a ; b */ + 1", fixture_engine(&roster, &engine).grammar())
                .unwrap(),
            "SELECT 1 /* a ; b */ + 1"
        );
        assert!(single_statement_for_grammar("  ; ", fixture_engine(&roster, &engine).grammar()).is_err());
        assert!(single_statement_for_grammar("-- only a comment", fixture_engine(&roster, &engine).grammar()).is_err());
    }
}

#[test]
fn tsql_statements_without_semicolons_are_refused() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let mssql = fixture_engine(&roster, &culprit_portable_roster::engine_ids::MSSQL);
    // SQL Server runs these as several statements: none may pass as one read.
    for text in [
        "SELECT 1 AS a COMMIT CREATE TABLE tempdb.dbo.x (a int)",
        "SELECT 1 EXEC sp_who",
        "SELECT 1 EXECUTE('DROP TABLE t')",
        "SELECT name FROM sys.tables SELECT 2",
        "SELECT 1 DECLARE @x int",
        "SELECT 1 SET NOCOUNT ON",
        "SELECT 1\nGO\nDROP TABLE t",
        "SELECT 1 DBCC FREEPROCCACHE",
        "SELECT 1 KILL 53",
        "SELECT 1 USE master",
        "SELECT 1 WAITFOR DELAY '00:00:10'",
        "SELECT a FROM t DELETE FROM t",
        "SELECT 1 BEGIN TRAN",
        "SELECT 1 IF 1 = 1 DROP TABLE t",
        "WITH x AS (SELECT 1 AS a) SELECT a FROM x SELECT 2",
        "SELECT 1 GRANT SELECT ON t TO public",
        "GRANT SELECT ON t TO u DROP TABLE t",
        "(@P1 int)SELECT a FROM t WHERE b = @P1 DELETE FROM t",
        // Parser differentials: a number before the dot, unbalanced parentheses.
        "SELECT 1.COMMIT CREATE TABLE tempdb.dbo.x (a int)",
        "SELECT 1. EXEC sp_who",
        "SELECT 1e.EXEC sp_who",
        "SELECT 1) EXEC sp_who",
    ] {
        assert!(single_statement_for_grammar(text, mssql.grammar()).is_err(), "{text}");
        assert!(!reads_only_for_grammar(text, mssql), "{text}");
        assert!(check_for_grammar(text, mssql).problem.is_some(), "{text}");
    }
    // One statement each, with the words that legitimately appear inside one.
    for (text, read) in [
        ("SELECT a FROM t UNION ALL SELECT b FROM u", true),
        ("SELECT a FROM t EXCEPT SELECT b FROM u", true),
        ("WITH x AS (SELECT 1 AS a) SELECT a FROM x", true),
        ("SELECT a FROM t WITH (NOLOCK)", true),
        ("SELECT TOP 5 WITH TIES a FROM t ORDER BY a", true),
        ("SELECT a FROM t INNER MERGE JOIN u ON t.id = u.id", false),
        ("SELECT t.[exec], t.[begin] FROM t", true),
        ("SELECT x.exec FROM t AS x", true),
        ("SELECT a FROM t WHERE b = @begin", true),
        ("SELECT a FROM t ORDER BY a OFFSET 0 ROWS FETCH NEXT 5 ROWS ONLY", true),
        ("SELECT a FROM t OPTION (USE HINT ('FORCE_LEGACY_CARDINALITY_ESTIMATION'))", true),
        ("UPDATE t SET a = 1 WHERE b = 2", false),
        (
            "MERGE t USING s ON t.id = s.id WHEN MATCHED THEN UPDATE SET a = s.a WHEN NOT MATCHED THEN INSERT (id) VALUES (s.id)",
            false,
        ),
        ("INSERT INTO t (a) SELECT a FROM u", false),
        ("INSERT INTO t EXEC p", false),
        ("WITH x AS (SELECT 1 AS a) DELETE FROM t WHERE a IN (SELECT a FROM x)", false),
        ("ALTER TABLE t DROP COLUMN c", false),
        ("DROP TABLE IF EXISTS t", false),
        ("ALTER DATABASE d SET SINGLE_USER WITH ROLLBACK IMMEDIATE", false),
        ("GRANT SELECT ON t TO u WITH GRANT OPTION", false),
        ("CREATE PROCEDURE p AS BEGIN SELECT 1 END", false),
        ("CREATE OR ALTER PROCEDURE p AS BEGIN SET NOCOUNT ON SELECT 1 END", false),
        ("DENY EXECUTE ON SCHEMA::app TO u", false),
        ("CREATE NONCLUSTERED INDEX ix ON t (a) WITH (ONLINE = ON)", false),
        ("(@P1 nvarchar(4000))SELECT id FROM shop.customers WHERE email = @P1", false),
    ] {
        assert!(single_statement_for_grammar(text, mssql.grammar()).is_ok(), "{text}");
        assert_eq!(reads_only_for_grammar(text, mssql), read, "{text}");
    }
}

#[test]
fn every_server_setting_must_agree() {
    let roster = culprit_portable_roster::builtin_roster();
    let mysql = fixture_engine(&roster, &culprit_portable_roster::engine_ids::MYSQL);
    // Under MySQL's default mode `"a\" , …"` is one string; under ANSI_QUOTES `"a\"` is a name and SLEEP is a call.
    let text = "SELECT \"a\\\" , SLEEP(5) -- \"";
    assert!(!reads_only_for_grammar(text, mysql), "{text}");
    // SQL Server with QUOTED_IDENTIFIER OFF reads `"…"` as a string: both readings still see one read.
    assert!(reads_only_for_grammar(
        "SELECT \"x\" AS a FROM t",
        fixture_engine(&roster, &culprit_portable_roster::engine_ids::MSSQL)
    ));
    assert!(reads_only_for_grammar("SELECT \"col\" FROM t", mysql));
}

#[test]
fn a_setting_where_the_text_never_parses_does_not_refuse_a_read() {
    let roster = culprit_portable_roster::builtin_roster();
    let mysql = fixture_engine(&roster, &culprit_portable_roster::engine_ids::MYSQL);
    let postgres = fixture_engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES);
    // Valid in the server's default mode; under the other backslash setting the quote never closes, so a server
    // running that way rejects the whole text and nothing runs.
    assert!(reads_only_for_grammar(r"SELECT 'it\'s' AS s", mysql));
    assert!(reads_only_for_grammar(r#"SELECT "a\"b" AS s"#, mysql));
    assert!(reads_only_for_grammar(r"SELECT 'C:\' AS p", postgres));
    // But MySQL runs multi-statement text one statement at a time: with backslashes literal, this is a SELECT, a
    // DELETE and an open quote, and the first two would run before the error.
    let text = r"SELECT 'a\'; DELETE FROM t; SELECT '";
    assert!(single_statement_for_grammar(text, mysql.grammar()).is_err(), "{text}");
    assert!(!reads_only_for_grammar(text, mysql), "{text}");
    // Errors that don't depend on settings refuse the text in every reading.
    assert!(!reads_only_for_grammar("SELECT 1 /* open", mysql));
    assert!(!reads_only_for_grammar("SELECT\u{a0}1", postgres));
}

#[test]
fn a_cursor_fetch_is_a_statement_but_offset_fetch_is_part_of_the_query() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let mssql = fixture_engine(&roster, &culprit_portable_roster::engine_ids::MSSQL);
    assert!(!reads_only_for_grammar("SELECT 1 AS a\rFETCH NEXT FROM c", mssql));
    assert!(!reads_only_for_grammar("SELECT name FROM sys.tables\u{c}FETCH NEXT FROM c", mssql));
    let paged = "SELECT name FROM sys.tables ORDER BY name OFFSET 10 ROWS FETCH NEXT 5 ROWS ONLY";
    assert!(reads_only_for_grammar(paged, mssql), "{paged}");
    assert!(reads_only_for_grammar("SELECT a FROM t ORDER BY a OFFSET 1 ROW FETCH FIRST 1 ROW ONLY", mssql));
    assert!(reads_only_for_grammar("SELECT CASE WHEN a = 1 THEN 'x' END AS b FROM t", mssql));
    assert!(!reads_only_for_grammar("SELECT 1 AS a END CONVERSATION @h", mssql));
    assert!(!reads_only_for_grammar("SELECT 1 AS a BREAK", mssql));
}

#[test]
#[cfg(feature = "native-profile")]
fn no_tsql_statement_keyword_hides_behind_any_separator() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let mssql = fixture_engine(&roster, &culprit_portable_roster::engine_ids::MSSQL);
    let separators = [" ", "\n", "\t", "\r", "\r\n", "/**/", "/* note */", " -- note\n", " -- note\r", ".", ") "];
    for keyword in mssql_statement_keywords().iter().filter(|k| **k != "WITH") {
        // The words that are statements only in context get it: END CONVERSATION, ADD SIGNATURE.
        let keyword = match *keyword {
            "END" => "END CONVERSATION",
            "ADD" => "ADD SIGNATURE",
            k => k,
        };
        for sep in separators {
            let text = format!("SELECT 1{sep}{keyword} x");
            assert!(!reads_only_for_grammar(&text, mssql), "{text:?}");
            assert!(single_statement_for_grammar(&text, mssql.grammar()).is_err(), "{text:?}");
        }
    }
}

#[test]
fn a_carriage_return_ends_a_line_comment() {
    let roster = culprit_portable_roster::builtin_roster();
    let postgres = fixture_engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES);
    assert!(!reads_only_for_grammar("SELECT 1 -- note\r, pg_stat_statements_reset()", postgres));
    assert!(
        single_statement_for_grammar(
            "SELECT 1 -- note\rCOMMIT CREATE TABLE t (a int)",
            fixture_engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar()
        )
        .is_err()
    );
    let mysql = fixture_engine(&roster, &culprit_portable_roster::engine_ids::MYSQL);
    let error = read_only_statement_for_grammar("SELECT 1 # note\r, GET_LOCK('a', 10)", mysql).unwrap_err();
    assert_eq!(
        error.detail,
        Some(culprit_model::error::ErrorDetail::Statement(StatementProblem::Lexical(LexError::UnusualWhitespace)))
    );
    assert!(!reads_only_for_grammar("SELECT 1 # note\r\n, GET_LOCK('a', 10)", mysql));
    assert_eq!(redact_sql_for_grammar("SELECT 1 # note\r quoted\n+ 2", mysql.grammar()), "SELECT ? # …\n+ ?");
    // An ordinary comment on its own line still reads.
    assert!(reads_only_for_grammar("SELECT 1 -- note\r\n", postgres));
}

#[test]
fn invisible_characters_never_hide_a_keyword() {
    let roster = culprit_portable_roster::builtin_roster();
    let mssql = fixture_engine(&roster, &culprit_portable_roster::engine_ids::MSSQL);
    for (text, engine) in [
        ("SELECT 1\u{00A0}EXEC sp_who", culprit_portable_roster::engine_ids::MSSQL),
        ("SELECT 1\u{200B}EXEC sp_who", culprit_portable_roster::engine_ids::MSSQL),
        ("SELECT 1\u{3000}EXEC sp_who", culprit_portable_roster::engine_ids::MSSQL),
        ("SELECT 1\u{2028}COMMIT", culprit_portable_roster::engine_ids::MSSQL),
        ("SELECT pg_stat_reset\u{FEFF}()", culprit_portable_roster::engine_ids::POSTGRES),
        ("SELECT 1\u{0000}; DROP TABLE t", culprit_portable_roster::engine_ids::MYSQL),
        ("SELECT 1\u{0085}KILL 53", culprit_portable_roster::engine_ids::MSSQL),
    ] {
        assert!(single_statement_for_grammar(text, fixture_engine(&roster, &engine).grammar()).is_err(), "{text:?}");
        assert!(!reads_only_for_grammar(text, fixture_engine(&roster, &engine)), "{text:?}");
    }
    // Non-ASCII inside strings, quoted names and plain identifiers is fine.
    assert!(reads_only_for_grammar("SELECT 'café\u{00A0}' AS x, [prénom] FROM t", mssql));
    assert!(reads_only_for_grammar(
        "SELECT prénom FROM clients",
        fixture_engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES)
    ));
    // A real qualified name still reads.
    assert!(reads_only_for_grammar("SELECT t.exec, [t].begin FROM t", mssql));
}

#[test]
fn replication_lag_arithmetic_is_a_read() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    let postgres = fixture_engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES);
    assert!(reads_only_for_grammar(
        "SELECT pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn) FROM pg_stat_replication",
        postgres
    ));
    assert!(!reads_only_for_grammar("SELECT pg_wal_replay_pause()", postgres));
}

#[test]
fn functions_with_side_effects_are_not_reads() {
    let roster = culprit_portable_roster::builtin_roster();
    let postgres = fixture_engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES);
    for text in [
        "SELECT pg_stat_statements_reset()",
        "SELECT pg_stat_reset_single_table_counters(0)",
        "SELECT pg_stat_reset()",
        "SELECT pg_create_logical_replication_slot('s', 'pgoutput')",
        "SELECT pg_drop_replication_slot('s')",
        "SELECT pg_log_backend_memory_contexts(1)",
        "SELECT * FROM crosstab('SELECT pg_terminate_backend(1)')",
        "SELECT pg_backup_start('x')",
        "SELECT \"pg_stat_statements_reset\"()",
    ] {
        assert!(!reads_only_for_grammar(text, postgres), "{text}");
    }
    for text in ["SELECT NEXT VALUE FOR s", "SELECT nextval(s)", "SELECT setval(s, 5)", "SELECT SLEEP(10)"] {
        assert!(
            !reads_only_for_grammar(text, fixture_engine(&roster, &culprit_portable_roster::engine_ids::MYSQL)),
            "{text}"
        );
    }
    // Ordinary functions still read.
    assert!(reads_only_for_grammar("SELECT lower(name), count(*) FROM t GROUP BY 1", postgres));
    assert!(reads_only_for_grammar("SELECT pg_size_pretty(pg_total_relation_size('t'))", postgres));
}

#[test]
fn stacked_statements_are_refused() {
    let roster = culprit_portable_roster::builtin_roster();
    for engine in ALL {
        assert!(
            single_statement_for_grammar("SELECT 1; DROP TABLE t", fixture_engine(&roster, &engine).grammar()).is_err()
        );
        assert!(
            single_statement_for_grammar("SELECT 1;\nSET x = 1;", fixture_engine(&roster, &engine).grammar()).is_err()
        );
        assert!(
            single_statement_for_grammar("SELECT 'unterminated", fixture_engine(&roster, &engine).grammar()).is_err()
        );
        assert!(single_statement_for_grammar("SELECT 1 /* open", fixture_engine(&roster, &engine).grammar()).is_err());
    }
}

#[test]
fn mysql_backslashes_and_comments_follow_the_server() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MYSQL]).unwrap();
    let mysql_grammar = fixture_engine(&roster, &culprit_portable_roster::engine_ids::MYSQL).grammar();
    // Under NO_BACKSLASH_ESCAPES the quote closes early and `; DROP` becomes a second statement: refuse either way.
    assert!(single_statement_for_grammar(r"SELECT 'a\'; DROP TABLE t; -- '", mysql_grammar).is_err());
    assert!(single_statement_for_grammar(r#"SELECT "a\"; DROP TABLE t; -- ""#, mysql_grammar).is_err());
    // `--` without a following space is arithmetic in MySQL, so the `;` is real.
    assert!(single_statement_for_grammar("SELECT 1--1; DROP TABLE t", mysql_grammar).is_err());
    assert_eq!(
        single_statement_for_grammar("SELECT 1 -- note; still a comment", mysql_grammar).unwrap(),
        "SELECT 1 -- note; still a comment"
    );
    assert_eq!(
        single_statement_for_grammar("SELECT 1 # note; comment", mysql_grammar).unwrap(),
        "SELECT 1 # note; comment"
    );
    assert!(single_statement_for_grammar("SELECT 1 /*!80000 ; DROP TABLE t */", mysql_grammar).is_err());
    assert!(single_statement_for_grammar("SELECT 1 /*M!100000 ; DROP TABLE t */", mysql_grammar).is_err());
    assert!(single_statement_for_grammar("SELECT /*+ NO_INDEX(t) */ a FROM t", mysql_grammar).is_ok());
    assert!(single_statement_for_grammar("SELECT `a;b` FROM t", mysql_grammar).is_ok());
    // MySQL block comments don't nest: the first `*/` ends it.
    assert!(single_statement_for_grammar("SELECT 1 /* /* */ ; DROP TABLE t */", mysql_grammar).is_err());
}

#[test]
fn postgres_quoting_is_followed() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    let postgres_grammar = fixture_engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES).grammar();
    assert!(single_statement_for_grammar("SELECT $$a;b$$, $tag$ ; $tag$", postgres_grammar).is_ok());
    assert!(single_statement_for_grammar("SELECT * FROM t WHERE id = $1", postgres_grammar).is_ok());
    assert!(single_statement_for_grammar("SELECT $$never closed; DROP TABLE t", postgres_grammar).is_err());
    assert!(single_statement_for_grammar(r"SELECT E'a\'; b'", postgres_grammar).is_ok());
    // With standard_conforming_strings off this closes early; with it on it doesn't: ambiguous, so refused.
    assert!(single_statement_for_grammar(r"SELECT 'a\'; DROP TABLE t; --'", postgres_grammar).is_err());
    assert!(single_statement_for_grammar("SELECT 1 /* outer /* inner ; */ still */", postgres_grammar).is_ok());
    assert!(single_statement_for_grammar(r#"SELECT "a;b" FROM t"#, postgres_grammar).is_ok());
    assert!(single_statement_for_grammar("SELECT 1 # 2; DROP TABLE t", postgres_grammar).is_err());
}

#[test]
fn mssql_brackets_are_names() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let mssql_grammar = fixture_engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar();
    assert!(single_statement_for_grammar("SELECT [a;b] FROM [t]]x]", mssql_grammar).is_ok());
    assert!(single_statement_for_grammar("SELECT * FROM #temp; DROP TABLE t", mssql_grammar).is_err());
}

#[test]
fn checks_name_the_risk() {
    let roster = culprit_portable_roster::builtin_roster();
    let postgres = fixture_engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES);
    assert!(check_for_grammar("select 1", postgres).reads_only);
    let every_row = check_for_grammar("DELETE FROM orders", postgres);
    assert_eq!((every_row.reads_only, every_row.verb.as_str()), (false, "DELETE"));
    assert!(every_row.warning.unwrap().contains("every row"));
    assert!(check_for_grammar("UPDATE orders SET note = '' WHERE id = 1", postgres).warning.is_none());
    assert!(
        check_for_grammar("DROP TABLE t", fixture_engine(&roster, &culprit_portable_roster::engine_ids::MSSQL))
            .warning
            .unwrap()
            .contains("removes")
    );
    assert!(check_for_grammar("SELECT * FROM t FOR UPDATE", postgres).warning.unwrap().contains("can't prove"));
    assert!(check_for_grammar("SELECT 1; SELECT 2", postgres).problem.is_some());
}

#[test]
fn reads_are_told_from_writes() {
    let roster = culprit_portable_roster::builtin_roster();
    let mssql = fixture_engine(&roster, &culprit_portable_roster::engine_ids::MSSQL);
    let postgres = fixture_engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES);
    let mysql = fixture_engine(&roster, &culprit_portable_roster::engine_ids::MYSQL);
    for engine in ALL {
        assert!(reads_only_for_grammar("SELECT a, b FROM t WHERE c = 'DELETE'", fixture_engine(&roster, &engine)));
        assert!(reads_only_for_grammar("  (SELECT 1)", fixture_engine(&roster, &engine)));
        assert!(!reads_only_for_grammar("DELETE FROM t", fixture_engine(&roster, &engine)));
        assert!(!reads_only_for_grammar("UPDATE t SET a = 1", fixture_engine(&roster, &engine)));
        assert!(!reads_only_for_grammar("SELECT a INTO t2 FROM t", fixture_engine(&roster, &engine)));
        assert!(!reads_only_for_grammar("SELECT 1; DELETE FROM t", fixture_engine(&roster, &engine)));
        assert!(!reads_only_for_grammar(
            "WITH gone AS (DELETE FROM t RETURNING *) SELECT * FROM gone",
            fixture_engine(&roster, &engine)
        ));
        assert!(!reads_only_for_grammar("SELECT * FROM t FOR UPDATE", fixture_engine(&roster, &engine)));
        assert!(!reads_only_for_grammar("EXEC sp_who", fixture_engine(&roster, &engine)));
        assert!(!reads_only_for_grammar("", fixture_engine(&roster, &engine)));
    }
    assert!(reads_only_for_grammar("WITH x AS (SELECT 1) SELECT * FROM x", mssql));
    assert!(!reads_only_for_grammar("SELECT * FROM t FOR SHARE", postgres));
    assert!(!reads_only_for_grammar("SELECT * FROM t LOCK IN SHARE MODE", mysql));
    assert!(!reads_only_for_grammar("SELECT NEXT VALUE FOR dbo.seq", mssql));
    assert!(!reads_only_for_grammar("SELECT * FROM t WITH (UPDLOCK) WHERE id = 1", mssql));
    assert!(!reads_only_for_grammar("SELECT * FROM OPENQUERY(remote, 'DELETE FROM t')", mssql));
    assert!(!reads_only_for_grammar("SELECT pg_terminate_backend(123)", postgres));
    assert!(!reads_only_for_grammar("SELECT set_config('default_transaction_read_only', 'off', false)", postgres));
    assert!(!reads_only_for_grammar("SELECT pg_advisory_lock(1)", postgres));
    assert!(!reads_only_for_grammar("SELECT query_to_xml('DELETE FROM t', true, true, '')", postgres));
    assert!(!reads_only_for_grammar("EXPLAIN ANALYZE SELECT * FROM t", postgres));
    assert!(reads_only_for_grammar("EXPLAIN SELECT * FROM t", postgres));
    assert!(reads_only_for_grammar("SHOW work_mem", postgres));
    assert!(!reads_only_for_grammar("SHOW work_mem", mssql));
    assert!(!reads_only_for_grammar("SELECT GET_LOCK('x', 10)", mysql));
    assert!(reads_only_for_grammar("SELECT nextval_count FROM stats", postgres));
    assert!(reads_only_for_grammar("SELECT `update` FROM t", mysql));
    assert!(!reads_only_for_grammar("SELECT 1 /*!80000 , (DELETE FROM t) */", mysql));
    // Quoted names call functions too.
    assert!(!reads_only_for_grammar(r#"SELECT "pg_terminate_backend"(123)"#, postgres));
    assert!(!reads_only_for_grammar(r#"SELECT pg_catalog."set_config"('a', 'b', false)"#, postgres));
    assert!(!reads_only_for_grammar(r#"SELECT U&"pg_terminate_backend"(1)"#, postgres));
    assert!(!reads_only_for_grammar("SELECT * FROM [openquery](remote, 'DELETE FROM t')", mssql));
    assert!(!reads_only_for_grammar("SELECT `get_lock`('a', 1)", mysql));
    assert!(!reads_only_for_grammar(r#"SELECT "get_lock"('a', 1)"#, mysql), "an identifier under ANSI_QUOTES");
    assert!(reads_only_for_grammar(r#"SELECT "Name", [Order] FROM t"#, mssql));
    assert!(reads_only_for_grammar(r#"SELECT "name" FROM "orders" WHERE "id" = 1"#, postgres));
    assert!(!reads_only_for_grammar("SELECT * FROM t FOR KEY SHARE", postgres));
}

#[test]
fn compound_updates_are_never_isolated_allocators() {
    let roster = culprit_portable_roster::builtin_roster();
    for engine in [
        culprit_portable_roster::engine_ids::MSSQL,
        culprit_portable_roster::engine_ids::POSTGRES,
        culprit_portable_roster::engine_ids::MYSQL,
        culprit_portable_roster::engine_ids::SQLITE,
    ] {
        assert!(!isolated_counter_update_for_grammar(
            "UPDATE orders SET n = n + 1, changed_at = CURRENT_TIMESTAMP RETURNING n",
            fixture_engine(&roster, &engine).grammar(),
            "n"
        ));
        assert!(!isolated_counter_update_for_grammar(
            "UPDATE orders SET n = n + 1 RETURNING n, status",
            fixture_engine(&roster, &engine).grammar(),
            "n"
        ));
        assert!(!isolated_counter_update_for_grammar(
            "UPDATE orders SET status = 1 RETURNING n",
            fixture_engine(&roster, &engine).grammar(),
            "n"
        ));
    }
    assert!(isolated_counter_update_for_grammar(
        "UPDATE orders SET n = n + 1 OUTPUT inserted.n WHERE id = @id",
        fixture_engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar(),
        "n"
    ));
    assert!(isolated_counter_update_for_grammar(
        "UPDATE orders SET n = n + 1 RETURNING n",
        fixture_engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES).grammar(),
        "n"
    ));
    assert!(isolated_counter_update_for_grammar(
        "UPDATE orders SET n = LAST_INSERT_ID(n + 1) WHERE id = ?",
        fixture_engine(&roster, &culprit_portable_roster::engine_ids::MYSQL).grammar(),
        "n"
    ));
    assert!(isolated_counter_update_for_grammar(
        "UPDATE orders SET n = n + 1 RETURNING n",
        fixture_engine(&roster, &culprit_portable_roster::engine_ids::SQLITE).grammar(),
        "n"
    ));
}

#[test]
fn a_returned_update_requires_the_same_assigned_column_and_the_registered_return_form() {
    use culprit_model::sql::returned_update_for_grammar;
    use culprit_portable_roster::engine_ids::{CLICKHOUSE, MSSQL, MYSQL, POSTGRES, SQLITE, YUGABYTE};

    let roster = culprit_portable_roster::builtin_roster();
    let projected = "UPDATE counters SET n = n + 1 WHERE id = ? RETURNING n";
    let inserted = "UPDATE counters SET n = n + 1 OUTPUT inserted.n WHERE id = ?";
    let function = "UPDATE counters SET n = LAST_INSERT_ID(n + ?) WHERE id = ?";
    for (engine, accepted) in [
        (POSTGRES, Some(projected)),
        (YUGABYTE, Some(projected)),
        (SQLITE, Some(projected)),
        (MSSQL, Some(inserted)),
        (MYSQL, Some(function)),
        (CLICKHOUSE, None),
    ] {
        let grammar = fixture_engine(&roster, &engine).grammar();
        for sql in [projected, inserted, function] {
            let update = returned_update_for_grammar(sql, grammar);
            assert_eq!(
                update.is_some_and(|update| update.increments && update.isolated),
                accepted == Some(sql),
                "{engine:?} {sql}"
            );
        }
    }
    let grammar = fixture_engine(&roster, &POSTGRES).grammar();
    let sql = r#"UPDATE "account.ledger" SET "Count"="Count"+1, updated_at=now() RETURNING "Count", status"#;
    let update = returned_update_for_grammar(sql, grammar).unwrap();
    assert_eq!(update.target.relation.as_str(), "account.ledger");
    assert_eq!(update.column.as_str(), "Count");
    assert!(update.increments);
    assert!(!update.isolated);
    for sql in [
        r#"UPDATE counters SET "Count"="Count"+1 RETURNING count"#,
        "UPDATE counters SET n = other.n + 1 RETURNING n",
        "UPDATE counters SET n = n + 1 RETURNING n * 2",
        "UPDATE counters SET n = n + 0 RETURNING n",
        "UPDATE counters SET n = n + 1 - 1 RETURNING n",
        "UPDATE counters SET n = n + 1 WHERE id = ? /* RETURNING n */",
        "UPDATE counters SET n = n + 1 WHERE label = 'RETURNING n'",
        "UPDATE counters SET n = n + 1 RETURNING n; UPDATE counters SET n = 0",
    ] {
        assert!(!returned_update_for_grammar(sql, grammar).is_some_and(|update| update.increments), "{sql}");
    }
}

#[test]
fn quoted_counter_operands_must_name_the_assigned_column_under_the_declared_grammar() {
    use culprit_model::sql::returned_update_for_grammar;
    use culprit_portable_roster::engine_ids::{MSSQL, SQLITE};

    let roster = culprit_portable_roster::builtin_roster();
    let sqlite = fixture_engine(&roster, &SQLITE).grammar();
    let sql = r#"UPDATE "counters" SET "n" = "n" + 1 WHERE "name" = ? RETURNING "n""#;
    let value = returned_update_for_grammar(sql, sqlite).unwrap();
    assert!(value.increments);
    assert_eq!(value.column.as_str(), "n");
    assert!(!value.isolated, "the double-quoted expression has an alternate lexical reading");
    let plain = returned_update_for_grammar("UPDATE counters SET n=n+1 WHERE name=? RETURNING n", sqlite).unwrap();
    assert!(plain.increments && plain.isolated);
    for sql in [
        r#"UPDATE counters SET n = "missing" + 1 RETURNING n"#,
        r#"UPDATE counters SET n = n + 1 RETURNING "missing""#,
        "UPDATE counters SET n = n + 1 RETURNING 'n'",
    ] {
        assert!(!returned_update_for_grammar(sql, sqlite).is_some_and(|update| update.increments), "{sql}");
    }
    let sql = r#"UPDATE counters SET n = "n" + 1 OUTPUT inserted.n"#;
    let mssql = fixture_engine(&roster, &MSSQL).grammar();
    assert!(!returned_update_for_grammar(sql, mssql).is_some_and(|update| update.increments));
}

#[test]
fn counter_shape_declines_undecoded_quoted_names() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    let cases = [
        (r#"UPDATE items SET "sample""count" = 1 RETURNING "sample""count""#, r#"sample""count"#),
        (r#"UPDATE items SET n = 1 RETURNING "sample""table".n"#, "n"),
        (r#"UPDATE items SET "sample\count" = 1 RETURNING "sample\count""#, r"sample\count"),
    ];
    assert_eq!(
        cases.map(|(sql, column)| isolated_counter_update_for_grammar(
            sql,
            fixture_engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES).grammar(),
            column
        )),
        [false, false, true]
    );
}

#[test]
fn cte_targets_decline_undecoded_quoted_names() {
    let roster = culprit_portable_roster::builtin_roster();
    let sql = r#"WITH pending AS (SELECT * FROM "sample\name") UPDATE pending SET n = 1"#;
    assert_eq!(
        [culprit_portable_roster::engine_ids::CLICKHOUSE, culprit_portable_roster::engine_ids::POSTGRES]
            .map(|engine| cte_write_target_for_grammar(sql, fixture_engine(&roster, &engine).grammar())),
        [None, Some(r"sample\name".to_owned())],
    );
}

#[test]
fn cte_targets_resolve_only_unambiguous_sources_on_every_engine() {
    let roster = culprit_portable_roster::builtin_roster();
    for engine in [
        culprit_portable_roster::engine_ids::MSSQL,
        culprit_portable_roster::engine_ids::POSTGRES,
        culprit_portable_roster::engine_ids::MYSQL,
        culprit_portable_roster::engine_ids::SQLITE,
    ] {
        assert_eq!(
            cte_write_target_for_grammar(
                "/* task */ WITH pending AS (SELECT * FROM shop.orders WHERE state = 0) UPDATE pending SET state = 1",
                fixture_engine(&roster, &engine).grammar()
            )
            .as_deref(),
            Some("shop.orders")
        );
        assert_eq!(
            cte_write_target_for_grammar(
                "WITH a AS (SELECT * FROM orders), b AS (SELECT * FROM a) DELETE FROM b",
                fixture_engine(&roster, &engine).grammar()
            )
            .as_deref(),
            Some("orders")
        );
        for sql in [
            "WITH a AS (SELECT * FROM orders o JOIN products p ON p.id = o.id) UPDATE a SET state = 1",
            "WITH a AS (SELECT * FROM orders o, products p) UPDATE a SET state = 1",
            "WITH a AS (SELECT * FROM a) UPDATE a SET state = 1",
            "WITH a AS (SELECT * FROM orders UNION SELECT * FROM products) UPDATE a SET state = 1",
        ] {
            assert_eq!(
                cte_write_target_for_grammar(sql, fixture_engine(&roster, &engine).grammar()),
                None,
                "{engine:?}: {sql}"
            );
        }
    }
    assert_eq!(
        cte_write_target_for_grammar("WITH [pending] AS (SELECT TOP (10) * FROM [shop].[orders] WITH (UPDLOCK, READPAST)) UPDATE [pending] SET state = 1", fixture_engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar())
        .as_deref(),
        Some("shop.orders")
    );
}

#[test]
fn extract_call_site_reads_marginalia_sqlcommenter_and_file_line_comments() {
    assert_eq!(
        extract_call_site(
            "SELECT * FROM orders WHERE customer_id = $1 /*application='shop',controller='orders',action='index',line='app/models/order.rb:42:in `recent`'*/"
        )
        .as_deref(),
        Some("app/models/order.rb:42:in 'recent' (controller=orders, action=index)")
    );
    assert_eq!(
        extract_call_site("/* file='src/orders/repo.ts', line='88', function='listOrders' */ SELECT * FROM orders")
            .as_deref(),
        Some("src/orders/repo.ts:88 (function=listOrders)")
    );
    assert_eq!(
        extract_call_site("-- app/services/checkout.py:142\nSELECT * FROM orders WHERE id = $1").as_deref(),
        Some("app/services/checkout.py:142")
    );
    assert_eq!(extract_call_site("SELECT '/* app/fake.py:10 */' FROM orders /* culprit */"), None);
    assert_eq!(extract_call_site("SELECT $$/* app/fake.py:10 */$$ FROM orders"), None);
    assert_eq!(extract_call_site("/* https://example.com/app.js:10 */ SELECT 1"), None);
    assert_eq!(extract_call_site("/* postgres://db.internal.rs:5432 */ SELECT 1"), None);
    assert_eq!(
        extract_call_site(r"/* file='C:\app\models\order.rb', line='42' */ SELECT 1").as_deref(),
        Some(r"C:\app\models\order.rb:42")
    );
    assert_eq!(
        extract_call_site(r"/* C:\app\models\order.rb:42 */ SELECT 1").as_deref(),
        Some(r"C:\app\models\order.rb:42")
    );
    assert_eq!(
        extract_call_site("/* controller=orders action=index file=app/models/order.rb line=42 */ SELECT 1").as_deref(),
        Some("app/models/order.rb:42 (controller=orders, action=index)")
    );
}
#[test]
fn ysql_uses_postgres_quoting_and_rejects_native_administration_in_reads() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::YUGABYTE]).unwrap();
    let yugabyte = fixture_engine(&roster, &culprit_portable_roster::engine_ids::YUGABYTE);
    assert!(reads_only_for_grammar("SELECT $$ DROP TABLE x; $$", yugabyte));
    assert!(reads_only_for_grammar("SELECT yb_servers()", yugabyte));
    assert!(!reads_only_for_grammar("SELECT YB_CREATE_GLOBAL_VIEW('public', 'pg_stat_statements_info')", yugabyte));
    assert!(!reads_only_for_grammar("SELECT yb_cancel_transaction('x')", yugabyte));
    assert!(!reads_only_for_grammar("SELECT set_config('x', 'y', false)", yugabyte));
    assert!(!reads_only_for_grammar("SELECT 1; UPDATE t SET n = 1", yugabyte));
}

#[test]
fn fuzz_sql_lexer_and_classifiers_never_panic_or_accept_injected_writes() {
    let roster = culprit_portable_roster::builtin_roster();
    const FRAGMENTS: &[&str] = &[
        "SELECT",
        "FROM",
        "WHERE",
        "orders",
        " ",
        "\t",
        "\n",
        "\r",
        "\r\n",
        ";",
        "'",
        "''",
        r"\'",
        "\"",
        "\"\"",
        r#"\"#,
        "`",
        "``",
        "[",
        "]",
        "]]",
        "$$",
        "$tag$",
        "$1",
        "@p0",
        ":id",
        "--",
        "#",
        "/*",
        "*/",
        "/*!80000",
        "/*M!100000",
        "/*+",
        "café",
        "日本語",
        "🚀",
        "\u{00A0}",
        "\u{200B}",
        "\u{FEFF}",
        "\u{0000}",
        "E'\\''",
        "N'x'",
        "0x1F",
        "1--1",
        "(",
        ")",
        ",",
        ".",
    ];
    let mut state = 0x853c_49e6_748f_ea9b_u64;
    let mut next_u64 = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    for _ in 0..500 {
        let len = (next_u64() as usize % 18) + 1;
        let mut sql = String::new();
        for _ in 0..len {
            let idx = next_u64() as usize % FRAGMENTS.len();
            sql.push_str(FRAGMENTS[idx]);
        }
        let _ = clean_identifier(&sql);
        let _ = extract_call_site(&sql);
        for engine in ALL {
            let verdict = check_for_grammar(&sql, fixture_engine(&roster, &engine));
            let ro = reads_only_for_grammar(&sql, fixture_engine(&roster, &engine));
            let single = single_statement_for_grammar(&sql, fixture_engine(&roster, &engine).grammar());
            let _ = tables_in_for_grammar(&sql, fixture_engine(&roster, &engine).grammar());
            let _ = creates_index_for_grammar(&sql, fixture_engine(&roster, &engine).grammar());
            let _ = unquote_identifier(&sql);

            assert_eq!(ro, verdict.reads_only, "reads_only and check().reads_only must agree on {engine:?}: {sql:?}");
            if ro {
                assert!(single.is_ok(), "reads_only implies single_statement on {engine:?}: {sql:?}");
                assert!(verdict.problem.is_none(), "reads_only implies no problem on {engine:?}: {sql:?}");
            }
        }
    }

    const MUTATING_TAILS: &[&str] = &[
        "; DELETE FROM orders",
        "; UPDATE orders SET status = 1",
        "; INSERT INTO orders VALUES (1)",
        "; DROP TABLE orders",
        "; ALTER TABLE orders DROP COLUMN status",
        "; TRUNCATE TABLE orders",
        "; EXEC sp_who",
        "; CREATE INDEX ix ON orders (id)",
        "; GRANT SELECT ON orders TO public",
        "-- comment\rDELETE FROM orders",
        "-- comment\nUPDATE orders SET status = 1",
    ];
    for engine in ALL {
        for tail in MUTATING_TAILS {
            let injected = format!("SELECT id, 'safe '' literal' FROM orders WHERE id = 1{tail}");
            assert!(
                !reads_only_for_grammar(&injected, fixture_engine(&roster, &engine)),
                "injected write accepted as reads_only on {engine:?}: {injected}"
            );
            if tail.starts_with(';') || engine == culprit_portable_roster::engine_ids::MSSQL {
                assert!(
                    single_statement_for_grammar(&injected, fixture_engine(&roster, &engine).grammar()).is_err(),
                    "injected write accepted as single_statement on {engine:?}: {injected}"
                );
            }
        }
    }
}

// What a person reads when text can't run or a statement deserves a second look, word for word: the messages come
// from locales/en.json.
#[test]
fn refusals_and_warnings_read_in_english() {
    let roster = culprit_portable_roster::builtin_roster();
    let postgres = fixture_engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES);
    let mut out = Vec::new();
    let error = |e: culprit_model::error::Error| match e.hint {
        Some(hint) => format!("{} | {hint}", e.message),
        None => e.message,
    };
    for (engine, sql) in [
        (culprit_portable_roster::engine_ids::POSTGRES, "SELECT 1; SELECT 2"),
        (culprit_portable_roster::engine_ids::POSTGRES, "   ;"),
        (culprit_portable_roster::engine_ids::MSSQL, "SELECT 1 COMMIT"),
        (culprit_portable_roster::engine_ids::POSTGRES, "SELECT 'never closed"),
        (culprit_portable_roster::engine_ids::POSTGRES, "SELECT 1 /* never closed"),
        (culprit_portable_roster::engine_ids::POSTGRES, "SELECT $$never closed"),
        (culprit_portable_roster::engine_ids::MYSQL, "SELECT /*! 1 */ 2"),
        (culprit_portable_roster::engine_ids::POSTGRES, "SELECT\u{200B}1"),
        (culprit_portable_roster::engine_ids::POSTGRES, "SELECT 1 -- note\u{2028}"),
    ] {
        out.push(format!(
            "{engine:?} {sql:?}: {}",
            single_statement_for_grammar(sql, fixture_engine(&roster, &engine).grammar())
                .map_err(error)
                .err()
                .unwrap_or_else(|| "one statement".into())
        ));
        let c = check_for_grammar(sql, fixture_engine(&roster, &engine));
        out.push(format!("  check: {:?} | {:?}", c.problem, c.warning));
    }
    for sql in [
        "UPDATE t SET a = 1",
        "DELETE FROM t",
        "TRUNCATE TABLE t",
        "DROP TABLE t",
        "ALTER TABLE t ADD c int",
        "SELECT * FROM t FOR UPDATE",
        "INSERT INTO t VALUES (1)",
    ] {
        out.push(format!("{sql}: {:?}", check_for_grammar(sql, postgres).warning));
    }
    let preview = |schema: &str, filter: Option<String>| TablePreviewOptions {
        schema: schema.into(),
        table: "orders".into(),
        filter,
        order: None,
        limit: 10,
    };
    for options in [
        preview("", None),
        preview("shop", Some("x".repeat(17 * 1024))),
        preview("shop", Some("1 = 1; DROP TABLE t".into())),
        preview("shop", Some("'open".into())),
    ] {
        out.push(table_preview_sql_for_grammar(postgres.grammar(), &options).map_err(error).err().unwrap_or_default());
    }
    let got = out.join("\n");
    assert_eq!(
        got,
        r#"EngineId("postgres") "SELECT 1; SELECT 2": This text holds more than one statement | Run or explain one statement at a time: select it in the editor first.
  check: Some("This text holds more than one statement") | None
EngineId("postgres") "   ;": There is no statement to run
  check: Some("There is no statement to run") | None
EngineId("mssql") "SELECT 1 COMMIT": This text holds more than one statement | SQL Server reads `COMMIT` here as the start of another statement. Run or explain one statement at a time.
  check: Some("This text holds more than one statement") | None
EngineId("postgres") "SELECT 'never closed": A quoted string or name is never closed
  check: Some("A quoted string or name is never closed") | None
EngineId("postgres") "SELECT 1 /* never closed": A /* comment */ is never closed
  check: Some("A /* comment */ is never closed") | None
EngineId("postgres") "SELECT $$never closed": A $$-quoted string is never closed
  check: Some("A $$-quoted string is never closed") | None
EngineId("mysql") "SELECT /*! 1 */ 2": Executable comments (/*! … */) aren't allowed here
  check: Some("Executable comments (/*! … */) aren't allowed here") | None
EngineId("postgres") "SELECT\u{200b}1": The text has a control character or unusual whitespace outside a string; retype it with plain spaces
  check: Some("The text has a control character or unusual whitespace outside a string; retype it with plain spaces") | None
EngineId("postgres") "SELECT 1 -- note\u{2028}": one statement
  check: None | None
UPDATE t SET a = 1: Some("There is no WHERE clause, so this changes every row in the table.")
DELETE FROM t: Some("There is no WHERE clause, so this changes every row in the table.")
TRUNCATE TABLE t: Some("This removes every row in the table.")
DROP TABLE t: Some("This removes the object and everything in it.")
ALTER TABLE t ADD c int: Some("This changes the structure; a large table can be locked while it runs.")
SELECT * FROM t FOR UPDATE: Some("Culprit can't prove this only reads: it locks rows, writes into a table, or calls a function with side effects.")
INSERT INTO t VALUES (1): None
Choose a schema and table to preview
The quick filter is too long | Use the SQL editor for larger queries
Enter a WHERE expression, without query clauses or statements | For example: status = 'open' AND amount > 100. Use the column headers to sort.
A quoted string or name is never closed"#
    );
}

#[test]
fn native_prefix_comments_survive_cut_tokens_without_turning_quoted_markers_into_comments() {
    let roster = culprit_portable_roster::builtin_roster();
    let mssql_grammar = fixture_engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar();
    for tail in ["'cut", "[cut", "/* cut"] {
        let prefix = format!("SELECT /* culprit */ {tail}");
        assert_eq!(block_comments_in_prefix_for_grammar(&prefix, mssql_grammar).unwrap().unwrap(), ["/* culprit */"]);
    }
    for prefix in [
        "SELECT N'/* culprit */'",
        "SELECT [/* culprit */]",
        "SELECT /* outer /* culprit */",
        "SELECT 1 -- /* culprit */",
    ] {
        assert!(block_comments_in_prefix_for_grammar(prefix, mssql_grammar).unwrap().unwrap().is_empty());
    }
    assert!(
        block_comments_in_prefix_for_grammar(
            "SELECT /*! executable */ 1",
            fixture_engine(&roster, &culprit_portable_roster::engine_ids::MYSQL).grammar()
        )
        .is_err()
    );
}

#[test]
fn sqlite_explain_refuses_pragmas_but_preserves_read_plans() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    let sqlite = fixture_engine(&roster, &culprit_portable_roster::engine_ids::SQLITE);
    for sql in [
        "EXPLAIN PRAGMA page_count",
        "EXPLAIN QUERY PLAN PRAGMA query_only = OFF",
        "EXPLAIN /* plan */ QUERY PLAN -- statement\n PrAgMa main.page_count",
        "EXPLAIN UPDATE items SET id = 2",
    ] {
        assert_eq!(
            read_only_statement_for_grammar(sql, sqlite).unwrap_err().code,
            culprit_model::error::ErrorCode::PermissionDenied,
            "{sql}"
        );
    }
    for sql in [
        "EXPLAIN SELECT 'PRAGMA'",
        "EXPLAIN QUERY PLAN SELECT 1",
        "EXPLAIN QUERY PLAN WITH items(id) AS (VALUES (42)) SELECT id FROM items",
    ] {
        assert_eq!(read_only_statement_for_grammar(sql, sqlite).unwrap(), sql);
    }
}

#[test]
fn statement_spans_skip_empty_statements_and_comment_trivia_in_each_mode() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MYSQL]).unwrap();
    let mysql_grammar = fixture_engine(&roster, &culprit_portable_roster::engine_ids::MYSQL).grammar();
    let sql = " ; /* leading */ SELECT 'é;'; # hold; DROP INDEX idx;\n SELECT 2 # trailing";
    let first = sql.find("SELECT").unwrap();
    let second = sql.find("SELECT 2").unwrap();
    let readings = statement_spans(sql, mysql_grammar);
    assert_eq!(readings.len(), 4);
    for spans in readings {
        assert_eq!(spans, [first..first + "SELECT 'é;';".len(), second..second + "SELECT 2".len()]);
    }
    assert!(statement_spans("# hold; SELECT 1;", mysql_grammar).iter().all(Vec::is_empty));
}

#[test]
fn statement_spans_keep_each_mode_and_its_completed_prefix() {
    let roster = culprit_portable_roster::builtin_roster();
    let postgres = fixture_engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES).grammar();
    let escaped = r"SELECT ARRAY[E'C:\'];still inside']; VACUUM FULL orders;";
    let readings = statement_spans(escaped, postgres);
    assert_eq!(readings.len(), 2);
    for spans in readings {
        let end = escaped.find(" VACUUM").unwrap();
        assert_eq!(spans, [0..end, end + 1..escaped.len()]);
    }

    let sql = r"SELECT 1; SELECT 'C:\'; VACUUM FULL orders; rest';";
    let readings = statement_spans(sql, postgres);
    let statements = |mode: usize| readings[mode].iter().map(|span| &sql[span.clone()]).collect::<Vec<_>>();
    assert_eq!(statements(0), ["SELECT 1;", r"SELECT 'C:\'; VACUUM FULL orders; rest';"]);
    assert_eq!(statements(1), ["SELECT 1;", r"SELECT 'C:\';", "VACUUM FULL orders;"]);

    let mysql = fixture_engine(&roster, &culprit_portable_roster::engine_ids::MYSQL).grammar();
    let sql = r#"SELECT "C:\"; SELECT 2; rest";"#;
    let readings = statement_spans(sql, mysql);
    let statements = |mode: usize| readings[mode].iter().map(|span| &sql[span.clone()]).collect::<Vec<_>>();
    assert_eq!(statements(0), [sql]);
    for mode in [1, 2, 3] {
        assert_eq!(statements(mode), [r#"SELECT "C:\";"#, "SELECT 2;"]);
    }
}

#[test]
fn grammar_facts_preserve_readings() {
    let roster = culprit_portable_roster::builtin_roster();
    let clickhouse_grammar = fixture_engine(&roster, &culprit_portable_roster::engine_ids::CLICKHOUSE).grammar();
    let postgres_grammar = fixture_engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES).grammar();
    fn spans(sql: &str, engine: EngineId) -> Vec<Vec<&str>> {
        let roster = culprit_portable_roster::builtin_roster();
        statement_spans(sql, fixture_engine(&roster, &engine).grammar())
            .into_iter()
            .map(|ranges| ranges.into_iter().map(|range| &sql[range]).collect())
            .collect()
    }

    let sql = "/* leading */ SELECT 'é;'; SELECT 2";
    for (engine, modes) in [
        (culprit_portable_roster::engine_ids::CLICKHOUSE, 1),
        (culprit_portable_roster::engine_ids::MSSQL, 2),
        (culprit_portable_roster::engine_ids::MYSQL, 4),
        (culprit_portable_roster::engine_ids::POSTGRES, 2),
        (culprit_portable_roster::engine_ids::SQLITE, 2),
        (culprit_portable_roster::engine_ids::YUGABYTE, 2),
    ] {
        assert_eq!(spans(sql, engine.clone()), vec![vec!["SELECT 'é;';", "SELECT 2"]; modes], "{engine:?}");
    }

    let sql = r#"SELECT "C:\"; SELECT 2; rest";"#;
    assert_eq!(
        spans(sql, culprit_portable_roster::engine_ids::MYSQL),
        [
            vec![sql],
            vec![r#"SELECT "C:\";"#, "SELECT 2;"],
            vec![r#"SELECT "C:\";"#, "SELECT 2;"],
            vec![r#"SELECT "C:\";"#, "SELECT 2;"]
        ]
    );
    let sql = r"SELECT 'C:\'; SELECT 2; rest';";
    for engine in [culprit_portable_roster::engine_ids::POSTGRES, culprit_portable_roster::engine_ids::YUGABYTE] {
        assert_eq!(spans(sql, engine), [vec![sql], vec![r"SELECT 'C:\';", "SELECT 2;"]]);
    }
    for engine in [
        culprit_portable_roster::engine_ids::POSTGRES,
        culprit_portable_roster::engine_ids::YUGABYTE,
        culprit_portable_roster::engine_ids::CLICKHOUSE,
    ] {
        let sql = "SELECT $note$first; /* inside */ $note$; SELECT 2";
        let expected = vec!["SELECT $note$first; /* inside */ $note$;", "SELECT 2"];
        let modes = if engine == culprit_portable_roster::engine_ids::CLICKHOUSE { 1 } else { 2 };
        assert_eq!(spans(sql, engine.clone()), vec![expected; modes]);
        assert_eq!(
            redact_sql_for_grammar(
                "SELECT $note$first; /* inside */ $note$, $1",
                fixture_engine(&roster, &engine).grammar()
            ),
            "SELECT '?', $1"
        );
    }

    let preview =
        TablePreviewOptions { schema: "shop".into(), table: "orders".into(), filter: None, order: None, limit: 7 };
    for (engine, sql) in [
        (culprit_portable_roster::engine_ids::MSSQL, "SELECT TOP (7) * FROM [shop].[orders]"),
        (culprit_portable_roster::engine_ids::MYSQL, "SELECT * FROM `shop`.`orders` LIMIT 7"),
        (culprit_portable_roster::engine_ids::CLICKHOUSE, "SELECT * FROM `shop`.`orders` LIMIT 7"),
        (culprit_portable_roster::engine_ids::SQLITE, "SELECT * FROM \"shop\".\"orders\" LIMIT 7"),
        (culprit_portable_roster::engine_ids::POSTGRES, "SELECT * FROM \"shop\".\"orders\" LIMIT 7"),
        (culprit_portable_roster::engine_ids::YUGABYTE, "SELECT * FROM \"shop\".\"orders\" LIMIT 7"),
    ] {
        assert_eq!(table_preview_sql_for_grammar(fixture_engine(&roster, &engine).grammar(), &preview).unwrap(), sql);
    }

    #[cfg(feature = "native-profile")]
    {
        use culprit_model::MaintenanceKind::*;
        use culprit_model::sql::maintenance_statement_for_grammar;
        for (engine, statement, kind) in [
            (
                culprit_portable_roster::engine_ids::POSTGRES,
                "CREATE INDEX CONCURRENTLY ON shop.orders (state)",
                IndexCreate,
            ),
            (culprit_portable_roster::engine_ids::YUGABYTE, "REINDEX INDEX shop.orders_by_state", IndexReindex),
            (
                culprit_portable_roster::engine_ids::MSSQL,
                "ALTER INDEX orders_by_state ON shop.orders REORGANIZE",
                IndexReorganize,
            ),
            (
                culprit_portable_roster::engine_ids::MYSQL,
                "CREATE OR REPLACE INDEX orders_by_state ON shop.orders (state)",
                IndexReplace,
            ),
            (culprit_portable_roster::engine_ids::CLICKHOUSE, "OPTIMIZE TABLE shop.orders", TableOptimize),
            (culprit_portable_roster::engine_ids::SQLITE, "ANALYZE orders", Statistics),
        ] {
            assert_eq!(
                maintenance_statement_for_grammar(statement, fixture_engine(&roster, &engine).grammar()).unwrap(),
                Some(kind),
                "{engine:?}"
            );
        }
        assert_eq!(
            maintenance_statement_for_grammar("CREATE INDEX orders_by_state ON orders (state)", clickhouse_grammar)
                .unwrap(),
            None
        );
    }
    #[cfg(not(feature = "native-profile"))]
    let _ = clickhouse_grammar;
    assert!(same_predicate(postgres_grammar, "state IS NULL", "STATE is null"));
    assert!(!same_predicate(
        fixture_engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar(),
        "state IS NULL",
        "STATE is null"
    ));

    let sql = "SELECT * FROM orders WHERE n = -7";
    assert_eq!(fingerprint_for_grammar(sql, postgres_grammar).display, "SELECT * FROM orders WHERE n = ?");
    assert_eq!(
        fingerprint_for_grammar(
            r#"SELECT "note""#,
            fixture_engine(&roster, &culprit_portable_roster::engine_ids::MYSQL).grammar()
        )
        .key,
        "select ?"
    );
    assert_eq!(
        redact_sql_for_grammar("INSERT INTO orders FORMAT CSV\nprivate-value", clickhouse_grammar),
        "INSERT INTO orders …"
    );
}

#[test]
fn clickhouse_redaction_keeps_escaped_double_quotes_inside_identifiers() {
    let roster = culprit_portable_roster::builtin_roster();
    // Both readers keep the escaped quote inside the ClickHouse name and end the PostgreSQL name at that quote.
    let sql = r#"SELECT "left\"--right", 17"#;
    assert_eq!(
        redact_sql_for_grammar(
            sql,
            fixture_engine(&roster, &culprit_portable_roster::engine_ids::CLICKHOUSE).grammar()
        ),
        r#"SELECT "left\"--right", ?"#
    );
    assert_eq!(
        redact_sql_for_grammar(sql, fixture_engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES).grammar()),
        r#"SELECT "left\"-- …"#
    );
}

#[test]
fn catalog_lookup_refuses_backslash_names_only_when_the_engine_cannot_resolve_them() {
    let roster = culprit_portable_roster::builtin_roster();
    let clickhouse_grammar = fixture_engine(&roster, &culprit_portable_roster::engine_ids::CLICKHOUSE).grammar();
    let postgres_grammar = fixture_engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES).grammar();
    let name = r#""order\items""#;

    assert_eq!(
        culprit_model::dialect::statement_identifier_prefix_for_grammar(clickhouse_grammar, name),
        None,
        "ClickHouse statement identifier"
    );
    assert!(
        culprit_model::dialect::catalog_identifier_parts_for_grammar(clickhouse_grammar, name).is_none(),
        "ClickHouse catalog identifier"
    );

    assert_eq!(culprit_model::dialect::statement_identifier_prefix_for_grammar(postgres_grammar, name), Some(name));
    let parts = culprit_model::dialect::catalog_identifier_parts_for_grammar(postgres_grammar, name).unwrap();
    assert!(matches!(parts.as_slice(), [part] if part.is_exact(r"order\items")));
}

#[test]
fn statement_identifier_prefix_does_not_truncate_engine_word_suffixes() {
    let roster = culprit_portable_roster::builtin_roster();
    for (engine, before_at, before_hash) in [
        (culprit_portable_roster::engine_ids::CLICKHOUSE, None, None),
        (culprit_portable_roster::engine_ids::MSSQL, None, None),
        (culprit_portable_roster::engine_ids::MYSQL, None, Some("orders")),
        (culprit_portable_roster::engine_ids::SQLITE, None, None),
        (culprit_portable_roster::engine_ids::POSTGRES, Some("orders"), Some("orders")),
        (culprit_portable_roster::engine_ids::YUGABYTE, Some("orders"), Some("orders")),
    ] {
        for (source, prefix) in [("orders@batch,", before_at), ("orders#batch,", before_hash)] {
            assert_eq!(
                culprit_model::dialect::statement_identifier_prefix_for_grammar(
                    fixture_engine(&roster, &engine).grammar(),
                    source
                ),
                prefix,
                "{engine:?} · {source}"
            );
        }
    }
}

#[test]
fn statement_spans_follow_double_quoted_name_escapes() {
    let roster = culprit_portable_roster::builtin_roster();
    let sql = r#"SELECT "left\"--right", 17"#;
    let postgres_statement = r#"SELECT "left\""#;

    assert_eq!(
        [culprit_portable_roster::engine_ids::CLICKHOUSE, culprit_portable_roster::engine_ids::POSTGRES].map(
            |engine| {
                statement_spans(sql, fixture_engine(&roster, &engine).grammar())
                    .into_iter()
                    .map(|ranges| ranges.into_iter().map(|range| &sql[range]).collect::<Vec<_>>())
                    .collect::<Vec<_>>()
            }
        ),
        [vec![vec![sql]], vec![vec![postgres_statement]; 2]],
    );
}

#[test]
fn read_admission_follows_double_quoted_name_escapes() {
    let roster = culprit_portable_roster::builtin_roster();
    let sql = r#"SELECT "sample\"-name" AS label"#;

    assert_eq!(
        [culprit_portable_roster::engine_ids::CLICKHOUSE, culprit_portable_roster::engine_ids::POSTGRES]
            .map(|engine| read_only_statement_for_grammar(sql, fixture_engine(&roster, &engine))
                .map_err(|error| error.detail)),
        [
            Ok(sql),
            Err(Some(culprit_model::error::ErrorDetail::Statement(StatementProblem::Lexical(LexError::UnclosedQuote))))
        ],
    );
}

#[test]
fn clickhouse_quoted_name_boundaries() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::CLICKHOUSE]).unwrap();
    use culprit_model::sql::lexer::{Token, lex_for_grammar};

    let grammar = fixture_engine(&roster, &culprit_portable_roster::engine_ids::CLICKHOUSE).grammar();
    let lex = |sql| lex_for_grammar(sql, grammar, grammar.modes[0]);
    assert_eq!(
        lex(r#""sample\\", label"#),
        Ok(vec![Token::Quoted(r"sample\\", b'"'), Token::Punct(','), Token::Word("label")]),
    );
    assert_eq!(lex(r#""sample\""#), Err(LexError::UnclosedQuote));
    assert_eq!(
        lex(r#"`sample\`name`"label\"name""#),
        Ok(vec![Token::Quoted(r"sample\`name", b'`'), Token::Quoted(r#"label\"name"#, b'"')]),
    );
}

#[test]
fn slash_comments_follow_the_engine_grammar() {
    let roster = culprit_portable_roster::builtin_roster();
    let sql = "SELECT 1 // note 'sample\n+ 2;\nSELECT 3";
    let first = "SELECT 1 // note 'sample\n+ 2";
    let engine = culprit_portable_roster::engine_ids::CLICKHOUSE;
    assert_eq!(f60_statement_texts(sql, engine.clone()), [vec!["SELECT 1 // note 'sample\n+ 2;", "SELECT 3"]]);
    assert_eq!(read_only_statement_for_grammar(first, fixture_engine(&roster, &engine)).unwrap(), first);
    assert_eq!(
        read_only_statement_for_grammar(sql, fixture_engine(&roster, &engine)).unwrap_err().detail,
        Some(culprit_model::error::ErrorDetail::Statement(StatementProblem::Multiple)),
    );
    assert_eq!(
        f60_statement_texts(sql, culprit_portable_roster::engine_ids::POSTGRES),
        [Vec::<&str>::new(), Vec::new()]
    );
    assert_eq!(
        redact_sql_for_grammar(sql, fixture_engine(&roster, &engine).grammar()),
        "SELECT ? // …\n+ ?;\nSELECT ?"
    );
    assert_eq!(
        fingerprint_for_grammar(sql, fixture_engine(&roster, &engine).grammar()).key,
        fingerprint_for_grammar("SELECT 1 + 2; SELECT 3", fixture_engine(&roster, &engine).grammar()).key,
    );
    assert_eq!(
        redact_prose_for_grammar(
            &format!("Query `{sql}` done"),
            fixture_engine(&roster, &engine).grammar(),
            ProseSource::Product,
        ),
        "Query …",
    );
    assert!(read_only_statement_for_grammar("SELECT 'a // b'", fixture_engine(&roster, &engine)).is_ok());
}

fn f60_statement_texts(sql: &str, engine: EngineId) -> Vec<Vec<&str>> {
    let roster = culprit_portable_roster::builtin_roster();
    statement_spans(sql, fixture_engine(&roster, &engine).grammar())
        .into_iter()
        .map(|ranges| ranges.into_iter().map(|range| &sql[range]).collect())
        .collect()
}

#[test]
fn line_comment_end_follows_the_engine_grammar() {
    let roster = culprit_portable_roster::builtin_roster();
    let sql = "SELECT 1 -- note\r'sample\n+ 2;\nSELECT 3";
    let first = "SELECT 1 -- note\r'sample\n+ 2";
    let crlf = "SELECT 1 -- note\r\n+ 2";
    let ambiguous =
        Some(culprit_model::error::ErrorDetail::Statement(StatementProblem::Lexical(LexError::UnusualWhitespace)));
    for engine in [
        culprit_portable_roster::engine_ids::CLICKHOUSE,
        culprit_portable_roster::engine_ids::MYSQL,
        culprit_portable_roster::engine_ids::SQLITE,
    ] {
        assert_eq!(
            read_only_statement_for_grammar(sql, fixture_engine(&roster, &engine)).unwrap_err().detail,
            ambiguous,
            "{engine:?}"
        );
        assert_eq!(
            read_only_statement_for_grammar(first, fixture_engine(&roster, &engine)).unwrap_err().detail,
            ambiguous,
            "{engine:?}"
        );
        assert_eq!(
            f60_statement_texts(sql, engine.clone()),
            vec![Vec::<&str>::new(); fixture_engine(&roster, &engine).grammar().modes.len()]
        );
        assert_eq!(read_only_statement_for_grammar(crlf, fixture_engine(&roster, &engine)).unwrap(), crlf);
        assert_eq!(
            redact_sql_for_grammar(sql, fixture_engine(&roster, &engine).grammar()),
            "SELECT ? -- …\n+ ?;\nSELECT ?"
        );
        assert_eq!(redact_sql_for_grammar(crlf, fixture_engine(&roster, &engine).grammar()), "SELECT ? -- …\r\n+ ?");
        assert_eq!(
            fingerprint_for_grammar(sql, fixture_engine(&roster, &engine).grammar()).key,
            fingerprint_for_grammar("SELECT 1 + 2; SELECT 3", fixture_engine(&roster, &engine).grammar()).key
        );
        assert_eq!(
            redact_prose_for_grammar(
                &format!("Query `{sql}` done"),
                fixture_engine(&roster, &engine).grammar(),
                ProseSource::Product,
            ),
            "Query …",
        );
    }
    assert_eq!(
        f60_statement_texts(sql, culprit_portable_roster::engine_ids::POSTGRES),
        [Vec::<&str>::new(), Vec::new()]
    );
    for (engine, opener) in [
        (culprit_portable_roster::engine_ids::CLICKHOUSE, "//"),
        (culprit_portable_roster::engine_ids::CLICKHOUSE, "#"),
        (culprit_portable_roster::engine_ids::MYSQL, "#"),
    ] {
        let text = sql.replace("--", opener);
        assert_eq!(
            read_only_statement_for_grammar(&text, fixture_engine(&roster, &engine)).unwrap_err().detail,
            ambiguous
        );
        assert_eq!(
            redact_sql_for_grammar(&text, fixture_engine(&roster, &engine).grammar()),
            format!("SELECT ? {opener} …\n+ ?;\nSELECT ?")
        );
    }
}

#[test]
fn hash_comments_follow_the_engine_grammar() {
    let roster = culprit_portable_roster::builtin_roster();
    let clickhouse = fixture_engine(&roster, &culprit_portable_roster::engine_ids::CLICKHOUSE);
    let mysql = fixture_engine(&roster, &culprit_portable_roster::engine_ids::MYSQL);
    let sql = "SELECT sample# note 'sample\n+ 2;\nSELECT 3";
    let first = "SELECT sample# note 'sample\n+ 2";
    let expected = vec!["SELECT sample# note 'sample\n+ 2;", "SELECT 3"];
    for engine in [culprit_portable_roster::engine_ids::CLICKHOUSE, culprit_portable_roster::engine_ids::MYSQL] {
        assert_eq!(
            f60_statement_texts(sql, engine.clone()),
            vec![expected.clone(); fixture_engine(&roster, &engine).grammar().modes.len()],
            "{engine:?}"
        );
        assert_eq!(read_only_statement_for_grammar(first, fixture_engine(&roster, &engine)).unwrap(), first);
        assert_eq!(
            culprit_model::dialect::statement_identifier_prefix_for_grammar(
                fixture_engine(&roster, &engine).grammar(),
                "sample# note"
            ),
            Some("sample")
        );
        assert_eq!(
            redact_sql_for_grammar(sql, fixture_engine(&roster, &engine).grammar()),
            "SELECT sample# …\n+ ?;\nSELECT ?"
        );
        assert_eq!(
            redact_prose_for_grammar(
                &format!("Query `{sql}` done"),
                fixture_engine(&roster, &engine).grammar(),
                ProseSource::Product,
            ),
            "Query …",
        );
        assert_eq!(
            fingerprint_for_grammar(sql, fixture_engine(&roster, &engine).grammar()).key,
            fingerprint_for_grammar("SELECT sample + 2; SELECT 3", fixture_engine(&roster, &engine).grammar()).key,
        );
    }
    assert_eq!(
        f60_statement_texts(sql, culprit_portable_roster::engine_ids::POSTGRES),
        [Vec::<&str>::new(), Vec::new()]
    );

    let bang = sql.replace("# ", "#! ");
    let first = expected[0].replace("# ", "#! ");
    assert_eq!(
        f60_statement_texts(&bang, culprit_portable_roster::engine_ids::CLICKHOUSE),
        [vec![first.as_str(), "SELECT 3"]]
    );

    for hash in ["#note", "#\t"] {
        let invalid = format!("SELECT 1 {hash}; SELECT 2");
        let first = format!("SELECT 1 {hash};");
        assert_eq!(
            f60_statement_texts(&invalid, culprit_portable_roster::engine_ids::CLICKHOUSE),
            [vec![first.as_str(), "SELECT 2"]]
        );
        assert_eq!(
            read_only_statement_for_grammar(&invalid, clickhouse).unwrap_err().detail,
            Some(culprit_model::error::ErrorDetail::Statement(StatementProblem::Multiple)),
        );
        assert_eq!(
            f60_statement_texts(&invalid, culprit_portable_roster::engine_ids::MYSQL),
            vec![vec!["SELECT 1"]; 4]
        );
    }
    assert_eq!(
        f60_statement_texts("SELECT 1 #", culprit_portable_roster::engine_ids::CLICKHOUSE),
        [vec!["SELECT 1 #"]]
    );
    assert_eq!(
        f60_statement_texts("SELECT 1 #", culprit_portable_roster::engine_ids::MYSQL),
        vec![vec!["SELECT 1"]; 4]
    );
    assert_eq!(redact_sql_for_grammar("SELECT 1 #sample data\n+ 2", clickhouse.grammar()), "SELECT ? …");
    assert_eq!(redact_sql_for_grammar("SELECT @sample# note\n+ 2", mysql.grammar()), "SELECT @sample# …\n+ ?");
    let f34 = "SELECT id FROM orders# hold; ALTER ...";
    assert_eq!(read_only_statement_for_grammar(f34, mysql).unwrap(), f34);
}

#[test]
fn block_comment_ends_at_the_first_close_on_sqlite() {
    let roster = culprit_portable_roster::builtin_roster();
    let mysql = fixture_engine(&roster, &culprit_portable_roster::engine_ids::MYSQL);
    let sql = "SELECT 1 /* note ' /* inner */ + 2;\nSELECT 3 -- */\n";
    let first = "SELECT 1 /* note ' /* inner */ + 2";
    let engine = culprit_portable_roster::engine_ids::SQLITE;
    assert_eq!(
        f60_statement_texts(sql, engine.clone()),
        vec![vec!["SELECT 1 /* note ' /* inner */ + 2;", "SELECT 3"]; 2]
    );
    assert_eq!(read_only_statement_for_grammar(first, fixture_engine(&roster, &engine)).unwrap(), first);
    assert_eq!(
        read_only_statement_for_grammar(sql, fixture_engine(&roster, &engine)).unwrap_err().detail,
        Some(culprit_model::error::ErrorDetail::Statement(StatementProblem::Multiple)),
    );
    assert_eq!(f60_statement_texts(sql, culprit_portable_roster::engine_ids::POSTGRES), vec![vec!["SELECT 1"]; 2]);
    assert!(
        read_only_statement_for_grammar(sql, fixture_engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES))
            .is_ok()
    );

    let overlap = "SELECT 1 /* note ' /*/ + 2;\nSELECT 3";
    let expected = vec!["SELECT 1 /* note ' /*/ + 2;", "SELECT 3"];
    assert_eq!(f60_statement_texts(overlap, culprit_portable_roster::engine_ids::MYSQL), vec![expected.clone(); 4]);
    assert_eq!(f60_statement_texts(overlap, engine.clone()), [expected.clone(), expected]);
    assert_eq!(
        f60_statement_texts(overlap, culprit_portable_roster::engine_ids::POSTGRES),
        [Vec::<&str>::new(), Vec::new()]
    );
    assert!(read_only_statement_for_grammar("SELECT 1 /* note */ + 2", mysql).is_ok());
    let executable = read_only_statement_for_grammar("SELECT 1 /*!80000 + 2 */", mysql).unwrap_err();
    assert_eq!(
        executable.detail,
        Some(culprit_model::error::ErrorDetail::Statement(StatementProblem::Lexical(LexError::ExecutableComment)))
    );
    assert_eq!(redact_sql_for_grammar(first, fixture_engine(&roster, &engine).grammar()), "SELECT ? …");
    assert_eq!(
        redact_prose_for_grammar(
            &format!("Query `{first}` done"),
            fixture_engine(&roster, &engine).grammar(),
            ProseSource::Product,
        ),
        "Query …"
    );
    assert_eq!(
        redact_sql_for_grammar("SELECT /*+ note /* sample */ 1", fixture_engine(&roster, &engine).grammar()),
        "SELECT …"
    );
    assert_eq!(
        fingerprint_for_grammar(first, fixture_engine(&roster, &engine).grammar()).key,
        fingerprint_for_grammar("SELECT 1 + 2", fixture_engine(&roster, &engine).grammar()).key
    );
    assert!(read_only_statement_for_grammar("SELECT 1 /* note", fixture_engine(&roster, &engine)).is_err());
}

#[test]
fn clickhouse_native_quotes_keep_comment_openers_in_their_tokens() {
    let roster = culprit_portable_roster::builtin_roster();
    let engine = culprit_portable_roster::engine_ids::CLICKHOUSE;
    let single = [
        "SELECT 1 AS “a//b”, 2",
        "SELECT 1 AS “a# b”, 2",
        "SELECT $1$a//b$1$, 2",
        "SELECT $1$a# b$1$, 2",
        "SELECT ‘a//b’, 2",
        "SELECT ‘a# b’, 2",
        "SELECT 1 AS“a/*b”, 2",
        "SELECT ‘a--b’, 2",
    ];
    let multiple = [
        "SELECT 1 AS “a//b”; SELECT 2",
        "SELECT 1 AS “a# b”; SELECT 2",
        "SELECT $1$a//b$1$; SELECT 2",
        "SELECT $1$a# b$1$; SELECT 2",
    ];
    assert_eq!(
        (
            single.map(|sql| f60_statement_texts(sql, engine.clone())),
            multiple.map(|sql| check_for_grammar(sql, fixture_engine(&roster, &engine)).problem_kind),
        ),
        (single.map(|sql| vec![vec![sql]]), multiple.map(|_| Some(StatementProblem::Multiple))),
    );
}

#[test]
fn sqlite_parameter_suffixes_keep_comment_openers_in_their_tokens() {
    let roster = culprit_portable_roster::builtin_roster();
    let engine = culprit_portable_roster::engine_ids::SQLITE;
    for sql in
        ["SELECT $arg(--note), 2", "SELECT @arg::part(/*note), 2", "SELECT :arg(--note), 2", "SELECT #arg(--note), 2"]
    {
        assert_eq!(
            f60_statement_texts(sql, engine.clone()),
            vec![vec![sql]; fixture_engine(&roster, &engine).grammar().modes.len()],
            "{sql}"
        );
    }
}

#[test]
fn native_quote_boundaries_keep_archive_values_opaque() {
    let roster = culprit_portable_roster::builtin_roster();
    let clickhouse = fixture_engine(&roster, &culprit_portable_roster::engine_ids::CLICKHOUSE);
    let single = "SELECT ‘a//sample’, $1$a# sample$1$, 2";
    assert_eq!(redact_sql_for_grammar(single, clickhouse.grammar()), "SELECT '?', '?', ?");
    assert_eq!(
        fingerprint_for_grammar(single, clickhouse.grammar()).key,
        fingerprint_for_grammar("SELECT 'a', 'b', 2", clickhouse.grammar()).key,
    );
    let name = "SELECT 1 AS “a//sample”, 2";
    assert_eq!(redact_sql_for_grammar(name, clickhouse.grammar()), "SELECT ? AS “a//sample”, ?");
    assert_eq!(
        redact_prose_for_grammar(&format!("Query `{name}` done"), clickhouse.grammar(), ProseSource::Product,),
        "Query …",
    );
    assert_eq!(culprit_model::dialect::statement_identifier_prefix_for_grammar(clickhouse.grammar(), "“sample”"), None);
    assert!(culprit_model::dialect::catalog_identifier_parts_for_grammar(clickhouse.grammar(), "“sample”").is_none());
    assert!(tables_in_for_grammar("SELECT * FROM sample.“other”", clickhouse.grammar()).is_empty());
    assert_eq!(
        tables_in_for_grammar("SELECT * FROM sample AS “other”, second", clickhouse.grammar()),
        ["sample", "second"]
    );
    assert!(!reads_only_for_grammar("SELECT “sample”(1)", clickhouse));
    assert_eq!(
        check_for_grammar("SELECT ‘unclosed", clickhouse).problem_kind,
        Some(StatementProblem::Lexical(LexError::UnclosedQuote)),
    );
    let sqlite = culprit_portable_roster::engine_ids::SQLITE;
    assert_eq!(
        redact_sql_for_grammar("SELECT #arg(--sample), 2", fixture_engine(&roster, &sqlite).grammar()),
        "SELECT …"
    );
}

#[test]
fn continued_escape_strings_keep_the_escape_mode() {
    let roster = culprit_portable_roster::builtin_roster();
    let sql = "SELECT E'a' -- note\n'b\\' -- sample', 2";
    for engine in [culprit_portable_roster::engine_ids::POSTGRES, culprit_portable_roster::engine_ids::YUGABYTE] {
        assert_eq!(f60_statement_texts(sql, engine.clone()), [vec![sql], vec![sql]]);
        assert_eq!(redact_sql_for_grammar(sql, fixture_engine(&roster, &engine).grammar()), "SELECT '?', ?");
        let glued = "SELECT 1#E'a' -- note\n'b\\' -- sample', 2";
        assert_eq!(f60_statement_texts(glued, engine.clone()), [vec![glued], vec![glued]]);
    }
}

#[test]
fn escape_strings_do_not_continue_across_spaces_or_block_comments() {
    let roster = culprit_portable_roster::builtin_roster();
    for engine in [culprit_portable_roster::engine_ids::POSTGRES, culprit_portable_roster::engine_ids::YUGABYTE] {
        for gap in [" ", " /* note */\n", "\n/* note */ "] {
            let sql = format!("SELECT E'a'{gap}'b', 2");
            assert_eq!(
                culprit_model::sql::lexer::literal_fragments_for_grammar(
                    &sql,
                    fixture_engine(&roster, &engine).grammar()
                ),
                Some(vec!["E'a'", "'b'"]),
                "{engine:?}: {sql:?}"
            );
        }
    }
}

#[test]
fn comment_boundaries_match_the_conformance_table() {
    let roster = culprit_portable_roster::builtin_roster();
    fn spans(sql: &str, engine: &EngineId, expected: &[&str]) {
        let roster = culprit_portable_roster::builtin_roster();
        assert_eq!(
            f60_statement_texts(sql, engine.clone()),
            vec![expected.to_vec(); fixture_engine(&roster, engine).grammar().modes.len()],
            "{engine:?}: {sql:?}",
        );
    }

    let clickhouse = culprit_portable_roster::engine_ids::CLICKHOUSE;
    for (sql, expected) in [
        ("//x\nSELECT 1", "SELECT 1"),
        ("SELECT 1 AS v//x\n", "SELECT 1 AS v"),
        ("SELECT 1//x\n+2", "SELECT 1//x\n+2"),
        ("SELECT 1+//x\n2", "SELECT 1+//x\n2"),
        ("SELECT 1 //", "SELECT 1"),
        ("///x\nSELECT 1", "SELECT 1"),
    ] {
        spans(sql, &clickhouse, &[expected]);
    }
    for fixture_owner in roster.engines() {
        let engine = fixture_owner.id();
        if engine != clickhouse {
            spans("SELECT 1 // x", &engine, &["SELECT 1 // x"]);
        }
        for sql in ["SELECT 'a//# /*b*/ -- c'", "SELECT \"a//# /*b*/ -- c\"", "SELECT 'a\rb' /* a\rb */"] {
            spans(sql, &engine, &[sql.strip_suffix(" /* a\rb */").unwrap_or(sql)]);
        }
        spans("SELECT 1 -- /*x*/\n+2", &engine, &["SELECT 1 -- /*x*/\n+2"]);
        spans("SELECT 1 /* -- x\n # x // x */ +2", &engine, &["SELECT 1 /* -- x\n # x // x */ +2"]);
        for sql in ["SELECT 1 /* x", "SELECT 1 /*", "SELECT 1 /*/"] {
            assert_eq!(
                check_for_grammar(sql, fixture_owner).problem_kind,
                Some(StatementProblem::Lexical(LexError::UnclosedComment))
            );
        }
        for sql in ["SELECT 1 /**/", "SELECT 1 /***/"] {
            spans(sql, &engine, &["SELECT 1"]);
        }
        let grammar = fixture_owner.grammar();
        if grammar.nested_block_comments {
            spans("SELECT 1 /*//*/ +2", &engine, &[]);
            spans("SELECT 1 /* a /* b */ +2 */", &engine, &["SELECT 1"]);
        } else {
            spans("SELECT 1 /*//*/ +2", &engine, &["SELECT 1 /*//*/ +2"]);
            spans("SELECT 1 /* a /* b */ +2 */", &engine, &["SELECT 1 /* a /* b */ +2 */"]);
        }
        if grammar.accept_backtick_identifiers {
            let sql = "SELECT `a//# /*b*/ -- c`";
            spans(sql, &engine, &[sql]);
        }
        if grammar.accept_bracket_identifiers {
            let sql = "SELECT [a//# /*b*/ -- c]";
            spans(sql, &engine, &[sql]);
        }
        if matches!(&engine, owner if *owner == culprit_portable_roster::engine_ids::POSTGRES || *owner == culprit_portable_roster::engine_ids::YUGABYTE || *owner == culprit_portable_roster::engine_ids::CLICKHOUSE)
        {
            let sql = "SELECT $tag$a//# /*b*/ -- c$tag$";
            spans(sql, &engine, &[sql]);
        }
        let line_openers: &[&str] = match engine {
            ref owner if *owner == culprit_portable_roster::engine_ids::CLICKHOUSE => &["--", "#", "//"],
            ref owner if *owner == culprit_portable_roster::engine_ids::MYSQL => &["--", "#"],
            _ => &["--"],
        };
        for opener in line_openers {
            for c in ['\x0c', '\x0b', '\u{0085}', '\u{2028}'] {
                spans(&format!("SELECT 1 {opener} x{c}; SELECT 2"), &engine, &["SELECT 1"]);
            }
            let crlf = format!("SELECT 1 {opener} x\r\n+2");
            spans(&crlf, &engine, &[&crlf]);
            for end in ["\r", "\r+2", "\r\r\n+2"] {
                let sql = format!("SELECT 1 {opener} x{end}");
                if matches!(&engine, owner if *owner == culprit_portable_roster::engine_ids::CLICKHOUSE || *owner == culprit_portable_roster::engine_ids::MYSQL || *owner == culprit_portable_roster::engine_ids::SQLITE)
                {
                    assert_eq!(
                        check_for_grammar(&sql, fixture_owner).problem_kind,
                        Some(StatementProblem::Lexical(LexError::UnusualWhitespace)),
                        "{engine:?}: {sql:?}",
                    );
                    spans(&sql, &engine, &[]);
                } else if end == "\r" {
                    spans(&sql, &engine, &["SELECT 1"]);
                } else {
                    spans(&sql, &engine, &[&sql]);
                }
            }
        }
        if !matches!(&engine, owner if *owner == culprit_portable_roster::engine_ids::CLICKHOUSE || *owner == culprit_portable_roster::engine_ids::MYSQL)
        {
            spans("SELECT 1 # 2", &engine, &["SELECT 1 # 2"]);
        }
    }

    for engine in [
        culprit_portable_roster::engine_ids::POSTGRES,
        culprit_portable_roster::engine_ids::YUGABYTE,
        culprit_portable_roster::engine_ids::MSSQL,
    ] {
        spans("--x\rSELECT 1", &engine, &["SELECT 1"]);
        spans("SELECT 1--x\r+2", &engine, &["SELECT 1--x\r+2"]);
        spans("SELECT 1+--x\r\n2", &engine, &["SELECT 1+--x\r\n2"]);
        spans("SELECT 1 --", &engine, &["SELECT 1"]);
    }
    for engine in [clickhouse.clone(), culprit_portable_roster::engine_ids::MYSQL] {
        spans("# x\nSELECT 1", &engine, &["SELECT 1"]);
    }
    for suffix in [" x", "\tx", "!x", "letter", "#x", "\n", ""] {
        for (prefix, code) in
            [("", ""), ("SELECT 1", "SELECT 1"), ("SELECT 1 AS v", "SELECT 1 AS v"), ("SELECT 'a'", "SELECT 'a'")]
        {
            let sql = format!("{prefix}#{suffix}");
            if code.is_empty() {
                spans(&sql, &culprit_portable_roster::engine_ids::MYSQL, &[]);
            } else {
                spans(&sql, &culprit_portable_roster::engine_ids::MYSQL, &[code]);
            }
        }
        for prefix in ["SELECT 1 ", "SELECT 1 AS v"] {
            let sql = format!("{prefix}#{suffix}");
            let expected = if suffix.starts_with([' ', '!']) { prefix.trim_end() } else { sql.trim_end() };
            spans(&sql, &clickhouse, &[expected]);
        }
    }
    for (engine, opener) in [
        (culprit_portable_roster::engine_ids::CLICKHOUSE, "# "),
        (culprit_portable_roster::engine_ids::CLICKHOUSE, "//"),
        (culprit_portable_roster::engine_ids::MYSQL, "#"),
    ] {
        let sql = format!("SELECT 1+{opener}x '--\n2");
        spans(&sql, &engine, &[&sql]);
        let sql = format!("SELECT 1 {opener} /*x*/\n+2");
        spans(&sql, &engine, &[&sql]);
    }
    let sql = "SELECT 1 // \"left\\\"\n; SELECT 2 // \"--\"";
    spans(sql, &clickhouse, &["SELECT 1 // \"left\\\"\n;", "SELECT 2"]);
    assert_eq!(
        check_for_grammar(sql, fixture_engine(&roster, &clickhouse)).problem_kind,
        Some(StatementProblem::Multiple)
    );
}

#[test]
fn archive_quote_lookahead_keeps_ambiguous_literal_bytes_masked() {
    let roster = culprit_portable_roster::builtin_roster();
    let cases = [
        (culprit_portable_roster::engine_ids::CLICKHOUSE, "SELECT 'a\\' F60_SENTINEL // rest' AS \"col'part\"\n, 'ok'"),
        (culprit_portable_roster::engine_ids::MYSQL, "SELECT 'a\\' F60_SENTINEL # rest' AS `col'part`\n, 'ok'"),
        (culprit_portable_roster::engine_ids::POSTGRES, "SELECT 'a\\' F60_SENTINEL -- rest' AS \"col'part\"\n, 'ok'"),
    ];
    assert_eq!(
        cases.each_ref().map(|(engine, sql)| {
            let out = redact_sql_for_grammar(sql, fixture_engine(&roster, engine).grammar());
            assert!(!out.contains("F60_SENTINEL"), "{engine:?}: {out}");
            out
        }),
        ["SELECT …", "SELECT …", "SELECT …"],
    );
}

#[test]
fn overlapping_comment_openers_stay_masked() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    let sqlite_grammar = fixture_engine(&roster, &culprit_portable_roster::engine_ids::SQLITE).grammar();
    let sql = "SELECT 1 /*+ F60_SENTINEL /*/ + 2";
    assert_eq!(redact_sql_for_grammar(sql, sqlite_grammar), "SELECT ? …");
    assert_eq!(
        redact_prose_for_grammar(&format!("Query `{sql}` done"), sqlite_grammar, ProseSource::Product,),
        "Query …",
    );
}

#[test]
fn overlapping_comment_openers_prevent_predicate_equivalence() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    assert!(!same_predicate(
        fixture_engine(&roster, &culprit_portable_roster::engine_ids::SQLITE).grammar(),
        "x /* a /*/ = 1",
        "x = 1"
    ));
}

#[test]
fn grammar_facts_preserve_read_admission() {
    let roster = culprit_portable_roster::builtin_roster();
    use culprit_model::error::{ErrorCode, ErrorDetail};

    fn refuse(
        engine: EngineId,
        sql: &str,
        code: ErrorCode,
        problem: Option<StatementProblem>,
        message: &str,
        hint: Option<&str>,
    ) {
        let roster = culprit_portable_roster::builtin_roster();
        let error = read_only_statement_for_grammar(sql, fixture_engine(&roster, &engine))
            .expect_err("statement must be refused");
        assert_eq!(
            (error.code, error.detail, error.message.as_str(), error.hint.as_deref()),
            (code, problem.map(ErrorDetail::Statement), message, hint),
            "{engine:?} · {sql:?}",
        );
        assert!(!reads_only_for_grammar(sql, fixture_engine(&roster, &engine)), "{engine:?} · {sql:?}");
    }

    let multiple = |engine, sql| {
        refuse(
            engine,
            sql,
            ErrorCode::InvalidInput,
            Some(StatementProblem::Multiple),
            "This text holds more than one statement",
            Some("Run or explain one statement at a time: select it in the editor first."),
        );
    };
    let lex = |engine, sql, problem, message| {
        refuse(engine, sql, ErrorCode::InvalidInput, Some(StatementProblem::Lexical(problem)), message, None);
    };
    let not_read = |engine, sql| {
        refuse(
            engine,
            sql,
            ErrorCode::PermissionDenied,
            None,
            "Only statements that read data run here",
            Some("Send a single SELECT: no writes, DDL, procedure calls or locking reads."),
        );
    };

    culprit_model::i18n::scope("en", || {
        for fixture_owner in roster.engines() {
            let engine = fixture_owner.id();
            let sql = "SELECT ';' /* ; hidden in comment */";
            assert_eq!(read_only_statement_for_grammar(sql, fixture_owner).unwrap(), sql, "{engine:?}");
            not_read(engine.clone(), "SELECT id INTO archived_orders FROM orders");
            multiple(engine.clone(), "SELECT ';'; /* commentary */ SELECT 2");
            lex(
                engine.clone(),
                "SELECT 'unclosed; SELECT 2",
                LexError::UnclosedQuote,
                "A quoted string or name is never closed",
            );
            lex(
                engine,
                "SELECT 1 /* never closed ; SELECT 2",
                LexError::UnclosedComment,
                "A /* comment */ is never closed",
            );
        }

        refuse(
            culprit_portable_roster::engine_ids::MSSQL,
            "SELECT [a;b] FROM orders PRINT 'notice'",
            ErrorCode::InvalidInput,
            Some(StatementProblem::Multiple),
            "This text holds more than one statement",
            Some(
                "SQL Server reads `PRINT` here as the start of another statement. Run or explain one statement at a time.",
            ),
        );
        refuse(
            culprit_portable_roster::engine_ids::MSSQL,
            "SELECT id FROM orders FOR UPDATE",
            ErrorCode::InvalidInput,
            Some(StatementProblem::Multiple),
            "This text holds more than one statement",
            Some(
                "SQL Server reads `UPDATE` here as the start of another statement. Run or explain one statement at a time.",
            ),
        );
        for engine in [culprit_portable_roster::engine_ids::POSTGRES, culprit_portable_roster::engine_ids::YUGABYTE] {
            multiple(engine.clone(), r"SELECT 'a\'; SELECT 2; -- '");
            multiple(engine, "SELECT 1 # 2; SELECT 3");
        }
        for engine in [
            culprit_portable_roster::engine_ids::POSTGRES,
            culprit_portable_roster::engine_ids::YUGABYTE,
            culprit_portable_roster::engine_ids::CLICKHOUSE,
        ] {
            let sql = "SELECT $$; SELECT 2$$";
            assert_eq!(read_only_statement_for_grammar(sql, fixture_engine(&roster, &engine)).unwrap(), sql);
            multiple(engine.clone(), "SELECT $test$; SELECT 2$test$; SELECT 3");
            lex(
                engine,
                "SELECT $$unclosed; SELECT 2",
                LexError::UnclosedDollarQuote,
                "A $$-quoted string is never closed",
            );
        }
        multiple(culprit_portable_roster::engine_ids::MYSQL, r"SELECT 'a\'; SELECT 2; -- '");
        multiple(culprit_portable_roster::engine_ids::MYSQL, r#"SELECT "a\"; SELECT 2; -- ""#);
        multiple(culprit_portable_roster::engine_ids::MYSQL, "SELECT 1--1; SELECT 2");
        multiple(culprit_portable_roster::engine_ids::MYSQL, "SELECT 1 /* outer /* inner */ ; SELECT 2");
        lex(
            culprit_portable_roster::engine_ids::MYSQL,
            r"SELECT 'a\'; SELECT 2; SELECT '",
            LexError::UnclosedQuote,
            "A quoted string or name is never closed",
        );
        for sql in ["SELECT 1 /*!80000 ; SELECT 2 */", "SELECT 1 /*M!100000 ; SELECT 2 */"] {
            lex(
                culprit_portable_roster::engine_ids::MYSQL,
                sql,
                LexError::ExecutableComment,
                "Executable comments (/*! … */) aren't allowed here",
            );
        }
        multiple(culprit_portable_roster::engine_ids::SQLITE, "SELECT `a;b` FROM orders; SELECT 2");
        not_read(culprit_portable_roster::engine_ids::SQLITE, "EXPLAIN QUERY PLAN PRAGMA query_only");
    });
}
