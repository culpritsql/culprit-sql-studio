use crate::Engine;
use crate::engines::mssql_statement_keywords;
use crate::sql::*;

#[test]
fn statement_problem_facts_do_not_depend_on_the_language() {
    for language in crate::i18n::languages() {
        crate::i18n::scope(&language.code, || {
            let unclosed = check("SELECT 'unfinished", Engine::Postgres);
            assert_eq!(unclosed.problem_kind, Some(StatementProblem::Lexical(LexError::UnclosedQuote)));
            assert!(unclosed.problem_kind.unwrap().is_unclosed());
            assert_eq!(check("SELECT 1; SELECT 2", Engine::Postgres).problem_kind, Some(StatementProblem::Multiple));
            assert_eq!(check("-- only a comment", Engine::Postgres).problem_kind, Some(StatementProblem::Empty));
            assert_eq!(check("SELECT 1", Engine::Postgres).problem_kind, None);
        });
    }
}

#[test]
fn foreign_key_coverage_cannot_come_from_a_filtered_or_mixed_script() {
    for engine in [Engine::Mssql, Engine::Postgres, Engine::Mysql, Engine::Sqlite] {
        for sql in [
            "CREATE INDEX ix_orders ON shop.orders (state)",
            "/* WHERE state = 1 */ CREATE INDEX ix_orders ON shop.orders (state)",
        ] {
            assert!(creates_unfiltered_index(sql, engine), "{engine:?}: {sql}");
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
            assert!(!creates_unfiltered_index(sql, engine), "{engine:?}: {sql}");
        }
    }
    assert!(creates_unfiltered_index("CREATE INDEX [where] ON [shop].[orders] ([where])", Engine::Mssql));
    assert!(creates_unfiltered_index("CREATE INDEX \"where\" ON shop.orders (\"where\")", Engine::Postgres));
    assert!(creates_unfiltered_index("CREATE INDEX `where` ON shop.orders (`where`)", Engine::Mysql));
}

#[test]
fn literal_offsets_do_not_accept_expressions_identifiers_or_nested_queries() {
    for engine in Engine::ALL {
        assert_eq!(offset_count("SELECT * FROM t OFFSET 12000 ROWS FETCH NEXT 10 ROWS ONLY", engine), Some(12000.0));
        for sql in [
            "SELECT 'OFFSET 12000' FROM t",
            "SELECT * FROM (SELECT * FROM t OFFSET 12000) q",
            "SELECT * FROM t OFFSET 12000 + 1",
            "SELECT * FROM t OFFSET :offset",
            "SELECT * FROM t /* OFFSET 12000 */",
            "SELECT * FROM t OFFSET 12000.5",
        ] {
            assert_eq!(offset_count(sql, engine), None, "{engine}: {sql}");
        }
    }
    assert_eq!(offset_count("SELECT * FROM t LIMIT 12000,20", Engine::Mysql), Some(12000.0));
    assert_eq!(offset_count("SELECT * FROM t LIMIT 12000,20", Engine::Sqlite), Some(12000.0));
}

#[test]
fn statistics_maintenance_is_code_not_a_table_name_or_comment() {
    for (text, table) in [
        ("UPDATE STATISTICS dbo.Orders WITH FULLSCAN", "Orders"),
        ("/* before */ UPDATE /* nested /* why */ */ STATISTICS [dbo].[Order Lines]", "Order Lines"),
        ("(@P1 int) UPDATE STATISTICS dbo.Orders", "Orders"),
        ("UPDATE STATISTICS [dbo].[set] WITH FULLSCAN", "set"),
        ("UPDATE STATISTICS [dbo].[Order]]Lines]", "Order]Lines"),
    ] {
        assert_eq!(mssql_statistics_target(text).as_deref(), Some(table), "{text}");
    }
    for text in [
        "-- UPDATE STATISTICS dbo.Orders\nSELECT * FROM dbo.Orders",
        "SELECT 'UPDATE STATISTICS dbo.Orders'",
        "UPDATE statistics SET value = 1",
        "UPDATE statistics s SET value = 1",
        "UPDATE statistics AS s SET value = 1",
        "UPDATE statistics_log SET value = 1",
        "UPDATE STATISTICS",
        "UPDATE STATISTICS dbo.",
        "UPDATE STATISTICS dbo.Orders /* unclosed",
        "UPDATE STATISTICS \"dbo\".\"Orders\"",
    ] {
        assert_eq!(mssql_statistics_target(text), None, "{text}");
    }
}

#[test]
fn a_recompile_hint_is_code_in_the_option_list() {
    for text in [
        "SELECT * FROM dbo.orders WHERE id = @P1 OPTION (RECOMPILE)",
        "select * from dbo.orders option (maxdop 1, /* why */ recompile, force order);",
        "SELECT * FROM dbo.orders OPTION (USE HINT ('DISABLE_PARAMETER_SNIFFING'), RECOMPILE)",
    ] {
        assert!(has_mssql_recompile_hint(text), "{text}");
    }
    for text in [
        "SELECT 'OPTION (RECOMPILE)' FROM dbo.orders",
        "SELECT \"OPTION (RECOMPILE)\", [RECOMPILE] FROM dbo.orders",
        "SELECT * FROM dbo.orders /* OPTION (RECOMPILE) */ OPTION (MAXDOP 1)",
        "SELECT * FROM dbo.orders -- OPTION (RECOMPILE)",
        "SELECT * FROM dbo.orders OPTION (USE HINT ('RECOMPILE'))",
        "SELECT * FROM dbo.orders OPTION (OPTIMIZE FOR (@RECOMPILE = 1))",
        "SELECT * FROM dbo.orders OPTION (RECOMPILE) /* unclosed",
    ] {
        assert!(!has_mssql_recompile_hint(text), "{text}");
    }
}

#[test]
fn a_limit_says_its_count_where_the_text_writes_it() {
    let m = Engine::Mysql;
    assert_eq!(limit_count("SELECT * FROM orders WHERE promo_code = 'X' LIMIT 50", m), Some(50.0));
    assert_eq!(limit_count("SELECT * FROM orders LIMIT 10, 50", m), Some(50.0));
    assert_eq!(limit_count("select * from orders limit 50 offset 10", Engine::Postgres), Some(50.0));
    assert_eq!(limit_count("SELECT * FROM `orders` WHERE `promo_code` = ? LIMIT ?", m), None);
    assert!(has_limit("SELECT * FROM `orders` WHERE `promo_code` = ? LIMIT ?", m));
    assert_eq!(limit_count("SELECT rate_limit FROM plans", m), None);
    assert!(!has_limit("SELECT rate_limit, limit_x FROM plans", m));
    // A LIMIT inside a string or a comment, or a subquery's, isn't the statement's: a number written there is data.
    assert_eq!(limit_count("SELECT * FROM notes WHERE body = 'LIMIT 4242'", m), None);
    assert_eq!(limit_count("SELECT * FROM notes LIMIT 5 /* LIMIT 4242 */", m), Some(5.0));
    assert_eq!(limit_count("SELECT * FROM notes LIMIT 5 -- x, 4242", m), Some(5.0));
    assert_eq!(limit_count("SELECT * FROM t WHERE id IN (SELECT id FROM u LIMIT 7)", m), None);
    assert_eq!(limit_count("SELECT * FROM notes LIMIT /* 4242 */ 5", m), None, "only a count right after it");
    assert_eq!(limit_count("SELECT * FROM notes LIMIT 99999999999", m), None, "not a page size");
    assert_eq!(limit_count("SELECT * FROM notes LIMIT 'x", m), None, "text the lexer can't read");
}

#[test]
fn session_statements_are_the_drivers_not_the_applications() {
    for text in [
        "BEGIN",
        "COMMIT;",
        "START TRANSACTION",
        "SAVEPOINT active_record_1",
        "SET autocommit = ?",
        "SET NAMES utf8mb4",
        "SHOW WARNINGS",
        "DISCARD ALL",
        "/* ping */ SELECT 1",
        "SELECT ?",
        "select $1",
        "PRAGMA foreign_keys = ?",
    ] {
        assert!(is_session_statement(text), "{text}");
    }
    for text in [
        "SELECT 1 FROM orders WHERE id = ?",
        "SELECT id FROM users",
        "SET NOCOUNT ON; SELECT * FROM t",
        "STARTUP",
        "UPDATE t SET a = 1",
        "SELECT count(*)",
    ] {
        assert!(!is_session_statement(text), "{text}");
    }
}

#[test]
fn a_cte_update_and_its_set_clause_are_one_statement() {
    let one = |text: &str| single_statement(text, Engine::Mssql).is_ok();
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
    let one = |text: &str| single_statement(text, Engine::Mssql).is_ok();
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
    assert_eq!(
        tables_in(
            "SELECT * FROM public.orders o JOIN customers c ON c.id = o.customer_id WHERE o.status = $1",
            Engine::Postgres
        ),
        vec!["public.orders", "customers"]
    );
    assert_eq!(
        tables_in("select a from [dbo].[Order Lines] l, dbo.Items AS i with (nolock)", Engine::Mssql),
        vec!["dbo.order lines", "dbo.items"]
    );
    assert_eq!(
        tables_in("INSERT INTO shop.events (a, b) SELECT a, b FROM `staging`.`events`", Engine::Mysql),
        vec!["shop.events", "staging.events"]
    );
    assert_eq!(
        tables_in("SELECT * FROM generate_series(1, 3) g JOIN LATERAL (SELECT 1) x ON true", Engine::Postgres),
        Vec::<String>::new()
    );
    assert_eq!(tables_in("UPDATE ONLY accounts SET n = n + 1 WHERE id = $1", Engine::Postgres), vec!["accounts"]);
    assert_eq!(tables_in("SELECT 1 FROM db.dbo.t", Engine::Mssql), vec!["dbo.t"]);
    assert_eq!(tables_in("INSERT dbo.hot (v) VALUES (@i)", Engine::Mssql), vec!["dbo.hot"]);
    assert_eq!(tables_in("DELETE FROM jobs WHERE id = $1", Engine::Postgres), vec!["jobs"]);
    assert!(tables_in("SELECT 'unterminated FROM x", Engine::Postgres).is_empty());
}

#[test]
fn relation_inspection_keeps_unambiguous_quoted_names() {
    for (engine, sql, table, alias) in [
        (Engine::Clickhouse, r#"SELECT * FROM "sample" AS "label""#, "sample", "label"),
        (Engine::Postgres, r#"SELECT * FROM "sample\name" AS "label\name""#, r"sample\name", r"label\name"),
    ] {
        assert_eq!(tables_in(sql, engine), [table]);
        assert_eq!(table_aliases(sql, engine), [(alias.to_owned(), table.to_owned())]);
    }
}

#[test]
fn relation_inspection_omits_escaped_table_components() {
    let queries = [
        r#"SELECT * FROM "sample\"name" AS label"#,
        r#"SELECT * FROM "sample\"schema".items AS label"#,
        r#"SELECT * FROM db."sample\"name" AS label"#,
        r#"SELECT * FROM "sample\"db".db.items AS label"#,
        r"SELECT * FROM `sample\`name` AS label",
        r#"SELECT * FROM db."sample\"name" AS label, items AS kept"#,
    ];
    let actual = queries.map(|sql| (tables_in(sql, Engine::Clickhouse), table_aliases(sql, Engine::Clickhouse)));
    let mut expected = std::array::from_fn(|_| (Vec::new(), Vec::new()));
    expected[5] = (vec!["items".to_owned()], vec![("kept".to_owned(), "items".to_owned())]);
    assert_eq!(actual, expected);
}

#[test]
fn relation_inspection_keeps_the_table_without_its_escaped_alias() {
    let queries = [
        r#"SELECT * FROM items AS "sample\"alias""#,
        r"SELECT * FROM items AS `sample\`alias`",
        r#"SELECT * FROM items AS "sample""alias""#,
    ];
    let actual = queries.map(|sql| (tables_in(sql, Engine::Clickhouse), table_aliases(sql, Engine::Clickhouse)));
    assert_eq!(actual, std::array::from_fn(|_| (vec!["items".to_owned()], Vec::new())));
}

const ALL: [Engine; 3] = [Engine::Mssql, Engine::Postgres, Engine::Mysql];

#[test]
fn one_statement_with_trailing_noise_is_fine() {
    for engine in ALL {
        assert_eq!(single_statement("  SELECT 1 ;; ", engine).unwrap(), "SELECT 1");
        assert_eq!(single_statement("SELECT 1; -- done\n", engine).unwrap(), "SELECT 1");
        assert_eq!(single_statement("SELECT 'a;b' AS x", engine).unwrap(), "SELECT 'a;b' AS x");
        assert_eq!(single_statement("SELECT 1 /* a ; b */ + 1", engine).unwrap(), "SELECT 1 /* a ; b */ + 1");
        assert!(single_statement("  ; ", engine).is_err());
        assert!(single_statement("-- only a comment", engine).is_err());
    }
}

#[test]
fn tsql_statements_without_semicolons_are_refused() {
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
        assert!(single_statement(text, Engine::Mssql).is_err(), "{text}");
        assert!(!reads_only(text, Engine::Mssql), "{text}");
        assert!(check(text, Engine::Mssql).problem.is_some(), "{text}");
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
        assert!(single_statement(text, Engine::Mssql).is_ok(), "{text}");
        assert_eq!(reads_only(text, Engine::Mssql), read, "{text}");
    }
}

#[test]
fn every_server_setting_must_agree() {
    // Under MySQL's default mode `"a\" , …"` is one string; under ANSI_QUOTES `"a\"` is a name and SLEEP is a call.
    let text = "SELECT \"a\\\" , SLEEP(5) -- \"";
    assert!(!reads_only(text, Engine::Mysql), "{text}");
    // SQL Server with QUOTED_IDENTIFIER OFF reads `"…"` as a string: both readings still see one read.
    assert!(reads_only("SELECT \"x\" AS a FROM t", Engine::Mssql));
    assert!(reads_only("SELECT \"col\" FROM t", Engine::Mysql));
}

#[test]
fn a_setting_where_the_text_never_parses_does_not_refuse_a_read() {
    // Valid in the server's default mode; under the other backslash setting the quote never closes, so a server
    // running that way rejects the whole text and nothing runs.
    assert!(reads_only(r"SELECT 'it\'s' AS s", Engine::Mysql));
    assert!(reads_only(r#"SELECT "a\"b" AS s"#, Engine::Mysql));
    assert!(reads_only(r"SELECT 'C:\' AS p", Engine::Postgres));
    // But MySQL runs multi-statement text one statement at a time: with backslashes literal, this is a SELECT, a
    // DELETE and an open quote, and the first two would run before the error.
    let text = r"SELECT 'a\'; DELETE FROM t; SELECT '";
    assert!(single_statement(text, Engine::Mysql).is_err(), "{text}");
    assert!(!reads_only(text, Engine::Mysql), "{text}");
    // Errors that don't depend on settings refuse the text in every reading.
    assert!(!reads_only("SELECT 1 /* open", Engine::Mysql));
    assert!(!reads_only("SELECT\u{a0}1", Engine::Postgres));
}

#[test]
fn a_cursor_fetch_is_a_statement_but_offset_fetch_is_part_of_the_query() {
    assert!(!reads_only("SELECT 1 AS a\rFETCH NEXT FROM c", Engine::Mssql));
    assert!(!reads_only("SELECT name FROM sys.tables\u{c}FETCH NEXT FROM c", Engine::Mssql));
    let paged = "SELECT name FROM sys.tables ORDER BY name OFFSET 10 ROWS FETCH NEXT 5 ROWS ONLY";
    assert!(reads_only(paged, Engine::Mssql), "{paged}");
    assert!(reads_only("SELECT a FROM t ORDER BY a OFFSET 1 ROW FETCH FIRST 1 ROW ONLY", Engine::Mssql));
    assert!(reads_only("SELECT CASE WHEN a = 1 THEN 'x' END AS b FROM t", Engine::Mssql));
    assert!(!reads_only("SELECT 1 AS a END CONVERSATION @h", Engine::Mssql));
    assert!(!reads_only("SELECT 1 AS a BREAK", Engine::Mssql));
}

#[test]
fn no_tsql_statement_keyword_hides_behind_any_separator() {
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
            assert!(!reads_only(&text, Engine::Mssql), "{text:?}");
            assert!(single_statement(&text, Engine::Mssql).is_err(), "{text:?}");
        }
    }
}

#[test]
fn a_carriage_return_ends_a_line_comment() {
    assert!(!reads_only("SELECT 1 -- note\r, pg_stat_statements_reset()", Engine::Postgres));
    assert!(single_statement("SELECT 1 -- note\rCOMMIT CREATE TABLE t (a int)", Engine::Mssql).is_err());
    let mysql = Engine::Mysql;
    let error = read_only_statement("SELECT 1 # note\r, GET_LOCK('a', 10)", mysql).unwrap_err();
    assert_eq!(
        error.detail,
        Some(crate::ErrorDetail::Statement(StatementProblem::Lexical(LexError::UnusualWhitespace)))
    );
    assert!(!reads_only("SELECT 1 # note\r\n, GET_LOCK('a', 10)", mysql));
    assert_eq!(crate::redact::redact_sql("SELECT 1 # note\r quoted\n+ 2", mysql), "SELECT ? # …\n+ ?");
    // An ordinary comment on its own line still reads.
    assert!(reads_only("SELECT 1 -- note\r\n", Engine::Postgres));
}

#[test]
fn invisible_characters_never_hide_a_keyword() {
    for (text, engine) in [
        ("SELECT 1\u{00A0}EXEC sp_who", Engine::Mssql),
        ("SELECT 1\u{200B}EXEC sp_who", Engine::Mssql),
        ("SELECT 1\u{3000}EXEC sp_who", Engine::Mssql),
        ("SELECT 1\u{2028}COMMIT", Engine::Mssql),
        ("SELECT pg_stat_reset\u{FEFF}()", Engine::Postgres),
        ("SELECT 1\u{0000}; DROP TABLE t", Engine::Mysql),
        ("SELECT 1\u{0085}KILL 53", Engine::Mssql),
    ] {
        assert!(single_statement(text, engine).is_err(), "{text:?}");
        assert!(!reads_only(text, engine), "{text:?}");
    }
    // Non-ASCII inside strings, quoted names and plain identifiers is fine.
    assert!(reads_only("SELECT 'café\u{00A0}' AS x, [prénom] FROM t", Engine::Mssql));
    assert!(reads_only("SELECT prénom FROM clients", Engine::Postgres));
    // A real qualified name still reads.
    assert!(reads_only("SELECT t.exec, [t].begin FROM t", Engine::Mssql));
}

#[test]
fn replication_lag_arithmetic_is_a_read() {
    assert!(reads_only(
        "SELECT pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn) FROM pg_stat_replication",
        Engine::Postgres
    ));
    assert!(!reads_only("SELECT pg_wal_replay_pause()", Engine::Postgres));
}

#[test]
fn functions_with_side_effects_are_not_reads() {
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
        assert!(!reads_only(text, Engine::Postgres), "{text}");
    }
    for text in ["SELECT NEXT VALUE FOR s", "SELECT nextval(s)", "SELECT setval(s, 5)", "SELECT SLEEP(10)"] {
        assert!(!reads_only(text, Engine::Mysql), "{text}");
    }
    // Ordinary functions still read.
    assert!(reads_only("SELECT lower(name), count(*) FROM t GROUP BY 1", Engine::Postgres));
    assert!(reads_only("SELECT pg_size_pretty(pg_total_relation_size('t'))", Engine::Postgres));
}

#[test]
fn stacked_statements_are_refused() {
    for engine in ALL {
        assert!(single_statement("SELECT 1; DROP TABLE t", engine).is_err());
        assert!(single_statement("SELECT 1;\nSET x = 1;", engine).is_err());
        assert!(single_statement("SELECT 'unterminated", engine).is_err());
        assert!(single_statement("SELECT 1 /* open", engine).is_err());
    }
}

#[test]
fn mysql_backslashes_and_comments_follow_the_server() {
    // Under NO_BACKSLASH_ESCAPES the quote closes early and `; DROP` becomes a second statement: refuse either way.
    assert!(single_statement(r"SELECT 'a\'; DROP TABLE t; -- '", Engine::Mysql).is_err());
    assert!(single_statement(r#"SELECT "a\"; DROP TABLE t; -- ""#, Engine::Mysql).is_err());
    // `--` without a following space is arithmetic in MySQL, so the `;` is real.
    assert!(single_statement("SELECT 1--1; DROP TABLE t", Engine::Mysql).is_err());
    assert_eq!(
        single_statement("SELECT 1 -- note; still a comment", Engine::Mysql).unwrap(),
        "SELECT 1 -- note; still a comment"
    );
    assert_eq!(single_statement("SELECT 1 # note; comment", Engine::Mysql).unwrap(), "SELECT 1 # note; comment");
    assert!(single_statement("SELECT 1 /*!80000 ; DROP TABLE t */", Engine::Mysql).is_err());
    assert!(single_statement("SELECT 1 /*M!100000 ; DROP TABLE t */", Engine::Mysql).is_err());
    assert!(single_statement("SELECT /*+ NO_INDEX(t) */ a FROM t", Engine::Mysql).is_ok());
    assert!(single_statement("SELECT `a;b` FROM t", Engine::Mysql).is_ok());
    // MySQL block comments don't nest: the first `*/` ends it.
    assert!(single_statement("SELECT 1 /* /* */ ; DROP TABLE t */", Engine::Mysql).is_err());
}

#[test]
fn postgres_quoting_is_followed() {
    let pg = Engine::Postgres;
    assert!(single_statement("SELECT $$a;b$$, $tag$ ; $tag$", pg).is_ok());
    assert!(single_statement("SELECT * FROM t WHERE id = $1", pg).is_ok());
    assert!(single_statement("SELECT $$never closed; DROP TABLE t", pg).is_err());
    assert!(single_statement(r"SELECT E'a\'; b'", pg).is_ok());
    // With standard_conforming_strings off this closes early; with it on it doesn't: ambiguous, so refused.
    assert!(single_statement(r"SELECT 'a\'; DROP TABLE t; --'", pg).is_err());
    assert!(single_statement("SELECT 1 /* outer /* inner ; */ still */", pg).is_ok());
    assert!(single_statement(r#"SELECT "a;b" FROM t"#, pg).is_ok());
    assert!(single_statement("SELECT 1 # 2; DROP TABLE t", pg).is_err());
}

#[test]
fn mssql_brackets_are_names() {
    assert!(single_statement("SELECT [a;b] FROM [t]]x]", Engine::Mssql).is_ok());
    assert!(single_statement("SELECT * FROM #temp; DROP TABLE t", Engine::Mssql).is_err());
}

#[test]
fn checks_name_the_risk() {
    let pg = Engine::Postgres;
    assert!(check("select 1", pg).reads_only);
    let every_row = check("DELETE FROM orders", pg);
    assert_eq!((every_row.reads_only, every_row.verb.as_str()), (false, "DELETE"));
    assert!(every_row.warning.unwrap().contains("every row"));
    assert!(check("UPDATE orders SET note = '' WHERE id = 1", pg).warning.is_none());
    assert!(check("DROP TABLE t", Engine::Mssql).warning.unwrap().contains("removes"));
    assert!(check("SELECT * FROM t FOR UPDATE", pg).warning.unwrap().contains("can't prove"));
    assert!(check("SELECT 1; SELECT 2", pg).problem.is_some());
}

#[test]
fn reads_are_told_from_writes() {
    for engine in ALL {
        assert!(reads_only("SELECT a, b FROM t WHERE c = 'DELETE'", engine));
        assert!(reads_only("  (SELECT 1)", engine));
        assert!(!reads_only("DELETE FROM t", engine));
        assert!(!reads_only("UPDATE t SET a = 1", engine));
        assert!(!reads_only("SELECT a INTO t2 FROM t", engine));
        assert!(!reads_only("SELECT 1; DELETE FROM t", engine));
        assert!(!reads_only("WITH gone AS (DELETE FROM t RETURNING *) SELECT * FROM gone", engine));
        assert!(!reads_only("SELECT * FROM t FOR UPDATE", engine));
        assert!(!reads_only("EXEC sp_who", engine));
        assert!(!reads_only("", engine));
    }
    assert!(reads_only("WITH x AS (SELECT 1) SELECT * FROM x", Engine::Mssql));
    assert!(!reads_only("SELECT * FROM t FOR SHARE", Engine::Postgres));
    assert!(!reads_only("SELECT * FROM t LOCK IN SHARE MODE", Engine::Mysql));
    assert!(!reads_only("SELECT NEXT VALUE FOR dbo.seq", Engine::Mssql));
    assert!(!reads_only("SELECT * FROM t WITH (UPDLOCK) WHERE id = 1", Engine::Mssql));
    assert!(!reads_only("SELECT * FROM OPENQUERY(remote, 'DELETE FROM t')", Engine::Mssql));
    assert!(!reads_only("SELECT pg_terminate_backend(123)", Engine::Postgres));
    assert!(!reads_only("SELECT set_config('default_transaction_read_only', 'off', false)", Engine::Postgres));
    assert!(!reads_only("SELECT pg_advisory_lock(1)", Engine::Postgres));
    assert!(!reads_only("SELECT query_to_xml('DELETE FROM t', true, true, '')", Engine::Postgres));
    assert!(!reads_only("EXPLAIN ANALYZE SELECT * FROM t", Engine::Postgres));
    assert!(reads_only("EXPLAIN SELECT * FROM t", Engine::Postgres));
    assert!(reads_only("SHOW work_mem", Engine::Postgres));
    assert!(!reads_only("SHOW work_mem", Engine::Mssql));
    assert!(!reads_only("SELECT GET_LOCK('x', 10)", Engine::Mysql));
    assert!(reads_only("SELECT nextval_count FROM stats", Engine::Postgres));
    assert!(reads_only("SELECT `update` FROM t", Engine::Mysql));
    assert!(!reads_only("SELECT 1 /*!80000 , (DELETE FROM t) */", Engine::Mysql));
    // Quoted names call functions too.
    assert!(!reads_only(r#"SELECT "pg_terminate_backend"(123)"#, Engine::Postgres));
    assert!(!reads_only(r#"SELECT pg_catalog."set_config"('a', 'b', false)"#, Engine::Postgres));
    assert!(!reads_only(r#"SELECT U&"pg_terminate_backend"(1)"#, Engine::Postgres));
    assert!(!reads_only("SELECT * FROM [openquery](remote, 'DELETE FROM t')", Engine::Mssql));
    assert!(!reads_only("SELECT `get_lock`('a', 1)", Engine::Mysql));
    assert!(!reads_only(r#"SELECT "get_lock"('a', 1)"#, Engine::Mysql), "an identifier under ANSI_QUOTES");
    assert!(reads_only(r#"SELECT "Name", [Order] FROM t"#, Engine::Mssql));
    assert!(reads_only(r#"SELECT "name" FROM "orders" WHERE "id" = 1"#, Engine::Postgres));
    assert!(!reads_only("SELECT * FROM t FOR KEY SHARE", Engine::Postgres));
}

fn mark(sql: &str) -> String {
    mark_mssql_statements(sql, "/* culprit */")
}

#[test]
fn marks_every_statement_keyword() {
    assert_eq!(mark("SELECT a FROM t"), "SELECT /* culprit */ a FROM t");
    assert_eq!(
        mark("INSERT INTO t (a) SELECT a FROM s; DELETE FROM s;\nexec dbo.refresh"),
        "INSERT /* culprit */ INTO t (a) SELECT /* culprit */ a FROM s; DELETE /* culprit */ FROM s;\nexec /* culprit */ dbo.refresh"
    );
    assert_eq!(
        mark("MERGE t USING s ON t.id = s.id WHEN MATCHED THEN UPDATE SET a = s.a;"),
        "MERGE /* culprit */ t USING s ON t.id = s.id WHEN MATCHED THEN UPDATE /* culprit */ SET a = s.a;"
    );
    assert_eq!(mark("EXECUTE('SELECT 1')"), "EXECUTE /* culprit */('SELECT 1')");
    // A common table expression's statement is marked, and so is its own SELECT.
    assert_eq!(
        mark("WITH old AS (SELECT id FROM t WHERE done = 1) UPDATE old SET archived = 1"),
        "WITH old AS (SELECT /* culprit */ id FROM t WHERE done = 1) UPDATE /* culprit */ old SET archived = 1"
    );
    // A batch that declares first: the SELECT after it is the statement Query Store keeps.
    assert_eq!(
        mark(
            "DECLARE @since datetime2 = DATEADD(day, -1, SYSUTCDATETIME());\nSELECT COUNT(*) FROM t WHERE at > @since"
        ),
        "DECLARE @since datetime2 = DATEADD(day, -1, SYSUTCDATETIME());\nSELECT /* culprit */ COUNT(*) FROM t WHERE at > @since"
    );
}

#[test]
fn never_marks_inside_strings_names_or_comments() {
    // The value written stays the person's.
    assert_eq!(mark("UPDATE t SET note = 'select'"), "UPDATE /* culprit */ t SET note = 'select'");
    assert_eq!(mark("UPDATE t SET note = N'it''s a delete'"), "UPDATE /* culprit */ t SET note = N'it''s a delete'");
    assert_eq!(mark("-- delete me\nSELECT 1"), "-- delete me\nSELECT /* culprit */ 1");
    assert_eq!(
        mark("/* select /* nested update */ exec */ SELECT 1"),
        "/* select /* nested update */ exec */ SELECT /* culprit */ 1"
    );
    assert_eq!(
        mark("SELECT [select], [a]]update] FROM [delete]"),
        "SELECT /* culprit */ [select], [a]]update] FROM [delete]"
    );
    assert_eq!(mark(r#"SELECT "update" FROM t"#), r#"SELECT /* culprit */ "update" FROM t"#);
    assert_eq!(mark("SELECT @select, selected FROM #select"), "SELECT /* culprit */ @select, selected FROM #select");
}

#[test]
fn leaves_text_without_a_statement_keyword_or_with_a_module_body_as_it_is() {
    for sql in [
        "DECLARE @x int = 1",
        "SET NOCOUNT ON",
        "TRUNCATE TABLE t",
        "CREATE PROCEDURE dbo.p AS SELECT 1",
        "create or alter view dbo.v as select a from t",
        "ALTER FUNCTION dbo.f() RETURNS TABLE AS RETURN (SELECT 1 AS a)",
        "CREATE TRIGGER tr ON t AFTER INSERT AS UPDATE t SET a = 1",
        // Text the lexer can't read is sent as written.
        "SELECT 'never closed",
    ] {
        assert_eq!(mark(sql), sql);
    }
}

#[test]
fn a_parameterized_statement_starts_after_its_parameter_list() {
    assert_eq!(
        without_parameter_list("(@par0 nvarchar(4000))update [app].[conversations] set n = n + 1"),
        "update [app].[conversations] set n = n + 1"
    );
    assert_eq!(without_parameter_list("  (@P1 int,@P2 decimal(10, 2))SELECT 1"), "SELECT 1");
    assert_eq!(without_parameter_list("(SELECT 1) UNION (SELECT 2)"), "(SELECT 1) UNION (SELECT 2)");
    assert_eq!(without_parameter_list("(@P1 int"), "(@P1 int");
}

#[test]
fn compound_updates_are_never_isolated_allocators() {
    for engine in [Engine::Mssql, Engine::Postgres, Engine::Mysql, Engine::Sqlite] {
        assert!(!isolated_counter_update(
            "UPDATE orders SET n = n + 1, changed_at = CURRENT_TIMESTAMP RETURNING n",
            engine,
            "n"
        ));
        assert!(!isolated_counter_update("UPDATE orders SET n = n + 1 RETURNING n, status", engine, "n"));
        assert!(!isolated_counter_update("UPDATE orders SET status = 1 RETURNING n", engine, "n"));
    }
    assert!(isolated_counter_update(
        "UPDATE orders SET n = n + 1 OUTPUT inserted.n WHERE id = @id",
        Engine::Mssql,
        "n"
    ));
    assert!(isolated_counter_update("UPDATE orders SET n = n + 1 RETURNING n", Engine::Postgres, "n"));
    assert!(isolated_counter_update("UPDATE orders SET n = LAST_INSERT_ID(n + 1) WHERE id = ?", Engine::Mysql, "n"));
    assert!(isolated_counter_update("UPDATE orders SET n = n + 1 RETURNING n", Engine::Sqlite, "n"));
}

#[test]
fn counter_shape_declines_undecoded_quoted_names() {
    let cases = [
        (r#"UPDATE items SET "sample""count" = 1 RETURNING "sample""count""#, r#"sample""count"#),
        (r#"UPDATE items SET n = 1 RETURNING "sample""table".n"#, "n"),
        (r#"UPDATE items SET "sample\count" = 1 RETURNING "sample\count""#, r"sample\count"),
    ];
    assert_eq!(cases.map(|(sql, column)| isolated_counter_update(sql, Engine::Postgres, column)), [false, false, true]);
}

#[test]
fn cte_targets_decline_undecoded_quoted_names() {
    let sql = r#"WITH pending AS (SELECT * FROM "sample\name") UPDATE pending SET n = 1"#;
    assert_eq!(
        [Engine::Clickhouse, Engine::Postgres].map(|engine| cte_write_target(sql, engine)),
        [None, Some(r"sample\name".to_owned())],
    );
}

#[test]
fn cte_targets_resolve_only_unambiguous_sources_on_every_engine() {
    for engine in [Engine::Mssql, Engine::Postgres, Engine::Mysql, Engine::Sqlite] {
        assert_eq!(
            cte_write_target(
                "/* task */ WITH pending AS (SELECT * FROM shop.orders WHERE state = 0) UPDATE pending SET state = 1",
                engine
            )
            .as_deref(),
            Some("shop.orders")
        );
        assert_eq!(
            cte_write_target("WITH a AS (SELECT * FROM orders), b AS (SELECT * FROM a) DELETE FROM b", engine)
                .as_deref(),
            Some("orders")
        );
        for sql in [
            "WITH a AS (SELECT * FROM orders o JOIN products p ON p.id = o.id) UPDATE a SET state = 1",
            "WITH a AS (SELECT * FROM orders o, products p) UPDATE a SET state = 1",
            "WITH a AS (SELECT * FROM a) UPDATE a SET state = 1",
            "WITH a AS (SELECT * FROM orders UNION SELECT * FROM products) UPDATE a SET state = 1",
        ] {
            assert_eq!(cte_write_target(sql, engine), None, "{engine:?}: {sql}");
        }
    }
    assert_eq!(
        cte_write_target(
            "WITH [pending] AS (SELECT TOP (10) * FROM [shop].[orders] WITH (UPDLOCK, READPAST)) UPDATE [pending] SET state = 1",
            Engine::Mssql
        )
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
    let engine = Engine::Yugabyte;
    assert!(reads_only("SELECT $$ DROP TABLE x; $$", engine));
    assert!(reads_only("SELECT yb_servers()", engine));
    assert!(!reads_only("SELECT YB_CREATE_GLOBAL_VIEW('public', 'pg_stat_statements_info')", engine));
    assert!(!reads_only("SELECT yb_cancel_transaction('x')", engine));
    assert!(!reads_only("SELECT set_config('x', 'y', false)", engine));
    assert!(!reads_only("SELECT 1; UPDATE t SET n = 1", engine));
}

#[test]
fn fuzz_sql_lexer_and_classifiers_never_panic_or_accept_injected_writes() {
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
            let verdict = check(&sql, engine);
            let ro = reads_only(&sql, engine);
            let single = single_statement(&sql, engine);
            let _ = tables_in(&sql, engine);
            let _ = creates_index(&sql, engine);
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
            assert!(!reads_only(&injected, engine), "injected write accepted as reads_only on {engine:?}: {injected}");
            if tail.starts_with(';') || engine == Engine::Mssql {
                assert!(
                    single_statement(&injected, engine).is_err(),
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
    let mut out = Vec::new();
    let error = |e: crate::Error| match e.hint {
        Some(hint) => format!("{} | {hint}", e.message),
        None => e.message,
    };
    for (engine, sql) in [
        (Engine::Postgres, "SELECT 1; SELECT 2"),
        (Engine::Postgres, "   ;"),
        (Engine::Mssql, "SELECT 1 COMMIT"),
        (Engine::Postgres, "SELECT 'never closed"),
        (Engine::Postgres, "SELECT 1 /* never closed"),
        (Engine::Postgres, "SELECT $$never closed"),
        (Engine::Mysql, "SELECT /*! 1 */ 2"),
        (Engine::Postgres, "SELECT\u{200B}1"),
        (Engine::Postgres, "SELECT 1 -- note\u{2028}"),
    ] {
        out.push(format!(
            "{engine:?} {sql:?}: {}",
            single_statement(sql, engine).map_err(error).err().unwrap_or_else(|| "one statement".into())
        ));
        let c = check(sql, engine);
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
        out.push(format!("{sql}: {:?}", check(sql, Engine::Postgres).warning));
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
        out.push(table_preview_sql(Engine::Postgres, &options).map_err(error).err().unwrap_or_default());
    }
    let got = out.join("\n");
    assert_eq!(
        got,
        r#"Postgres "SELECT 1; SELECT 2": This text holds more than one statement | Run or explain one statement at a time: select it in the editor first.
  check: Some("This text holds more than one statement") | None
Postgres "   ;": There is no statement to run
  check: Some("There is no statement to run") | None
Mssql "SELECT 1 COMMIT": This text holds more than one statement | SQL Server reads `COMMIT` here as the start of another statement. Run or explain one statement at a time.
  check: Some("This text holds more than one statement") | None
Postgres "SELECT 'never closed": A quoted string or name is never closed
  check: Some("A quoted string or name is never closed") | None
Postgres "SELECT 1 /* never closed": A /* comment */ is never closed
  check: Some("A /* comment */ is never closed") | None
Postgres "SELECT $$never closed": A $$-quoted string is never closed
  check: Some("A $$-quoted string is never closed") | None
Mysql "SELECT /*! 1 */ 2": Executable comments (/*! … */) aren't allowed here
  check: Some("Executable comments (/*! … */) aren't allowed here") | None
Postgres "SELECT\u{200b}1": The text has a control character or unusual whitespace outside a string; retype it with plain spaces
  check: Some("The text has a control character or unusual whitespace outside a string; retype it with plain spaces") | None
Postgres "SELECT 1 -- note\u{2028}": one statement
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
    for tail in ["'cut", "[cut", "/* cut"] {
        let prefix = format!("SELECT /* culprit */ {tail}");
        assert_eq!(block_comments_in_prefix(&prefix, Engine::Mssql).unwrap().unwrap(), ["/* culprit */"]);
    }
    for prefix in [
        "SELECT N'/* culprit */'",
        "SELECT [/* culprit */]",
        "SELECT /* outer /* culprit */",
        "SELECT 1 -- /* culprit */",
    ] {
        assert!(block_comments_in_prefix(prefix, Engine::Mssql).unwrap().unwrap().is_empty());
    }
    assert!(block_comments_in_prefix("SELECT /*! executable */ 1", Engine::Mysql).is_err());
}

#[test]
fn sqlite_explain_refuses_pragmas_but_preserves_read_plans() {
    let engine = Engine::Sqlite;
    for sql in [
        "EXPLAIN PRAGMA page_count",
        "EXPLAIN QUERY PLAN PRAGMA query_only = OFF",
        "EXPLAIN /* plan */ QUERY PLAN -- statement\n PrAgMa main.page_count",
        "EXPLAIN UPDATE items SET id = 2",
    ] {
        assert_eq!(read_only_statement(sql, engine).unwrap_err().code, crate::ErrorCode::PermissionDenied, "{sql}");
    }
    for sql in [
        "EXPLAIN SELECT 'PRAGMA'",
        "EXPLAIN QUERY PLAN SELECT 1",
        "EXPLAIN QUERY PLAN WITH items(id) AS (VALUES (42)) SELECT id FROM items",
    ] {
        assert_eq!(read_only_statement(sql, engine).unwrap(), sql);
    }
}

#[test]
fn statement_spans_skip_empty_statements_and_comment_trivia_in_each_mode() {
    let sql = " ; /* leading */ SELECT 'é;'; # hold; DROP INDEX idx;\n SELECT 2 # trailing";
    let first = sql.find("SELECT").unwrap();
    let second = sql.find("SELECT 2").unwrap();
    let readings = statement_spans(sql, Engine::Mysql.grammar());
    assert_eq!(readings.len(), 4);
    for spans in readings {
        assert_eq!(spans, [first..first + "SELECT 'é;';".len(), second..second + "SELECT 2".len()]);
    }
    assert!(statement_spans("# hold; SELECT 1;", Engine::Mysql.grammar()).iter().all(Vec::is_empty));
}

#[test]
fn statement_spans_keep_each_mode_and_its_completed_prefix() {
    let postgres = Engine::Postgres.grammar();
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

    let mysql = Engine::Mysql.grammar();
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
    fn spans(sql: &str, engine: Engine) -> Vec<Vec<&str>> {
        statement_spans(sql, engine.grammar())
            .into_iter()
            .map(|ranges| ranges.into_iter().map(|range| &sql[range]).collect())
            .collect()
    }

    let sql = "/* leading */ SELECT 'é;'; SELECT 2";
    for (engine, modes) in [
        (Engine::Clickhouse, 1),
        (Engine::Mssql, 2),
        (Engine::Mysql, 4),
        (Engine::Postgres, 2),
        (Engine::Sqlite, 2),
        (Engine::Yugabyte, 2),
    ] {
        assert_eq!(spans(sql, engine), vec![vec!["SELECT 'é;';", "SELECT 2"]; modes], "{engine:?}");
    }

    let sql = r#"SELECT "C:\"; SELECT 2; rest";"#;
    assert_eq!(
        spans(sql, Engine::Mysql),
        [
            vec![sql],
            vec![r#"SELECT "C:\";"#, "SELECT 2;"],
            vec![r#"SELECT "C:\";"#, "SELECT 2;"],
            vec![r#"SELECT "C:\";"#, "SELECT 2;"]
        ]
    );
    let sql = r"SELECT 'C:\'; SELECT 2; rest';";
    for engine in [Engine::Postgres, Engine::Yugabyte] {
        assert_eq!(spans(sql, engine), [vec![sql], vec![r"SELECT 'C:\';", "SELECT 2;"]]);
    }
    for engine in [Engine::Postgres, Engine::Yugabyte, Engine::Clickhouse] {
        let sql = "SELECT $note$first; /* inside */ $note$; SELECT 2";
        let expected = vec!["SELECT $note$first; /* inside */ $note$;", "SELECT 2"];
        let modes = if engine == Engine::Clickhouse { 1 } else { 2 };
        assert_eq!(spans(sql, engine), vec![expected; modes]);
        assert_eq!(crate::redact::redact_sql("SELECT $note$first; /* inside */ $note$, $1", engine), "SELECT '?', $1");
    }

    let preview =
        TablePreviewOptions { schema: "shop".into(), table: "orders".into(), filter: None, order: None, limit: 7 };
    for (engine, sql) in [
        (Engine::Mssql, "SELECT TOP (7) * FROM [shop].[orders]"),
        (Engine::Mysql, "SELECT * FROM `shop`.`orders` LIMIT 7"),
        (Engine::Clickhouse, "SELECT * FROM `shop`.`orders` LIMIT 7"),
        (Engine::Sqlite, "SELECT * FROM \"shop\".\"orders\" LIMIT 7"),
        (Engine::Postgres, "SELECT * FROM \"shop\".\"orders\" LIMIT 7"),
        (Engine::Yugabyte, "SELECT * FROM \"shop\".\"orders\" LIMIT 7"),
    ] {
        assert_eq!(table_preview_sql(engine, &preview).unwrap(), sql);
    }

    use crate::maintenance::MaintenanceKind::*;
    for (engine, statement, kind) in [
        (Engine::Postgres, "CREATE INDEX CONCURRENTLY ON shop.orders (state)", IndexCreate),
        (Engine::Yugabyte, "REINDEX INDEX shop.orders_by_state", IndexReindex),
        (Engine::Mssql, "ALTER INDEX orders_by_state ON shop.orders REORGANIZE", IndexReorganize),
        (Engine::Mysql, "CREATE OR REPLACE INDEX orders_by_state ON shop.orders (state)", IndexReplace),
        (Engine::Clickhouse, "OPTIMIZE TABLE shop.orders", TableOptimize),
        (Engine::Sqlite, "ANALYZE orders", Statistics),
    ] {
        assert_eq!(maintenance_statement(statement, engine).unwrap(), Some(kind), "{engine:?}");
    }
    assert_eq!(
        maintenance_statement("CREATE INDEX orders_by_state ON orders (state)", Engine::Clickhouse).unwrap(),
        None
    );
    assert!(same_predicate(Engine::Postgres.grammar(), "state IS NULL", "STATE is null"));
    assert!(!same_predicate(Engine::Mssql.grammar(), "state IS NULL", "STATE is null"));

    let sql = "SELECT * FROM orders WHERE n = -7";
    assert_eq!(crate::fingerprint::fingerprint(sql, Engine::Postgres).display, "SELECT * FROM orders WHERE n = ?");
    assert_eq!(crate::fingerprint::fingerprint(r#"SELECT "note""#, Engine::Mysql).key, "select ?");
    assert_eq!(
        crate::redact::redact_sql("INSERT INTO orders FORMAT CSV\nprivate-value", Engine::Clickhouse),
        "INSERT INTO orders FORMAT …"
    );
}

#[test]
fn clickhouse_redaction_keeps_escaped_double_quotes_inside_identifiers() {
    // Both readers keep the escaped quote inside the ClickHouse name and end the PostgreSQL name at that quote.
    let sql = r#"SELECT "left\"--right", 17"#;
    assert_eq!(crate::redact::redact_sql(sql, Engine::Clickhouse), r#"SELECT "left\"--right", ?"#);
    assert_eq!(crate::redact::redact_sql(sql, Engine::Postgres), r#"SELECT "left\"-- …"#);
}

#[test]
fn catalog_lookup_refuses_backslash_names_only_when_the_engine_cannot_resolve_them() {
    let name = r#""order\items""#;

    assert_eq!(Engine::Clickhouse.statement_identifier_prefix(name), None, "ClickHouse statement identifier");
    assert!(Engine::Clickhouse.catalog_identifier_parts(name).is_none(), "ClickHouse catalog identifier");

    assert_eq!(Engine::Postgres.statement_identifier_prefix(name), Some(name));
    let parts = Engine::Postgres.catalog_identifier_parts(name).unwrap();
    assert!(matches!(parts.as_slice(), [part] if part.is_exact(r"order\items")));
}

#[test]
fn statement_identifier_prefix_does_not_truncate_engine_word_suffixes() {
    for (engine, before_at, before_hash) in [
        (Engine::Clickhouse, None, None),
        (Engine::Mssql, None, None),
        (Engine::Mysql, None, Some("orders")),
        (Engine::Sqlite, None, None),
        (Engine::Postgres, Some("orders"), Some("orders")),
        (Engine::Yugabyte, Some("orders"), Some("orders")),
    ] {
        for (source, prefix) in [("orders@batch,", before_at), ("orders#batch,", before_hash)] {
            assert_eq!(engine.statement_identifier_prefix(source), prefix, "{engine:?} · {source}");
        }
    }
}

#[test]
fn statement_spans_follow_double_quoted_name_escapes() {
    let sql = r#"SELECT "left\"--right", 17"#;
    let postgres_statement = r#"SELECT "left\""#;

    assert_eq!(
        [Engine::Clickhouse, Engine::Postgres].map(|engine| {
            statement_spans(sql, engine.grammar())
                .into_iter()
                .map(|ranges| ranges.into_iter().map(|range| &sql[range]).collect::<Vec<_>>())
                .collect::<Vec<_>>()
        }),
        [vec![vec![sql]], vec![vec![postgres_statement]; 2]],
    );
}

#[test]
fn read_admission_follows_double_quoted_name_escapes() {
    let sql = r#"SELECT "sample\"-name" AS label"#;

    assert_eq!(
        [Engine::Clickhouse, Engine::Postgres]
            .map(|engine| read_only_statement(sql, engine).map_err(|error| error.detail)),
        [Ok(sql), Err(Some(crate::ErrorDetail::Statement(StatementProblem::Lexical(LexError::UnclosedQuote))))],
    );
}

#[test]
fn clickhouse_quoted_name_boundaries() {
    use super::lexer::{Token, lex_for_grammar};

    let grammar = Engine::Clickhouse.grammar();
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
    let sql = "SELECT 1 // note 'sample\n+ 2;\nSELECT 3";
    let first = "SELECT 1 // note 'sample\n+ 2";
    let engine = Engine::Clickhouse;
    assert_eq!(f60_statement_texts(sql, engine), [vec!["SELECT 1 // note 'sample\n+ 2;", "SELECT 3"]]);
    assert_eq!(read_only_statement(first, engine).unwrap(), first);
    assert_eq!(
        read_only_statement(sql, engine).unwrap_err().detail,
        Some(crate::ErrorDetail::Statement(StatementProblem::Multiple)),
    );
    assert_eq!(f60_statement_texts(sql, Engine::Postgres), [Vec::<&str>::new(), Vec::new()]);
    assert_eq!(crate::redact::redact_sql(sql, engine), "SELECT ? // …\n+ ?;\nSELECT ?");
    assert_eq!(
        crate::fingerprint::fingerprint(sql, engine).key,
        crate::fingerprint::fingerprint("SELECT 1 + 2; SELECT 3", engine).key,
    );
    assert_eq!(
        crate::redact::redact_prose(&format!("Query `{sql}` done"), engine),
        "Query `SELECT ? // …\n+ ?;\nSELECT ?` done",
    );
    assert!(read_only_statement("SELECT 'a // b'", engine).is_ok());
}

fn f60_statement_texts(sql: &str, engine: Engine) -> Vec<Vec<&str>> {
    statement_spans(sql, engine.grammar())
        .into_iter()
        .map(|ranges| ranges.into_iter().map(|range| &sql[range]).collect())
        .collect()
}

#[test]
fn line_comment_end_follows_the_engine_grammar() {
    let sql = "SELECT 1 -- note\r'sample\n+ 2;\nSELECT 3";
    let first = "SELECT 1 -- note\r'sample\n+ 2";
    let crlf = "SELECT 1 -- note\r\n+ 2";
    let ambiguous = Some(crate::ErrorDetail::Statement(StatementProblem::Lexical(LexError::UnusualWhitespace)));
    for engine in [Engine::Clickhouse, Engine::Mysql, Engine::Sqlite] {
        assert_eq!(read_only_statement(sql, engine).unwrap_err().detail, ambiguous, "{engine:?}");
        assert_eq!(read_only_statement(first, engine).unwrap_err().detail, ambiguous, "{engine:?}");
        assert_eq!(f60_statement_texts(sql, engine), vec![Vec::<&str>::new(); engine.grammar().modes.len()]);
        assert_eq!(read_only_statement(crlf, engine).unwrap(), crlf);
        assert_eq!(crate::redact::redact_sql(sql, engine), "SELECT ? -- …\n+ ?;\nSELECT ?");
        assert_eq!(crate::redact::redact_sql(crlf, engine), "SELECT ? -- …\r\n+ ?");
        assert_eq!(
            crate::fingerprint::fingerprint(sql, engine).key,
            crate::fingerprint::fingerprint("SELECT 1 + 2; SELECT 3", engine).key
        );
        assert_eq!(
            crate::redact::redact_prose(&format!("Query `{sql}` done"), engine),
            "Query `SELECT ? -- …\n+ ?;\nSELECT ?` done",
        );
    }
    assert_eq!(f60_statement_texts(sql, Engine::Postgres), [Vec::<&str>::new(), Vec::new()]);
    for (engine, opener) in [(Engine::Clickhouse, "//"), (Engine::Clickhouse, "#"), (Engine::Mysql, "#")] {
        let text = sql.replace("--", opener);
        assert_eq!(read_only_statement(&text, engine).unwrap_err().detail, ambiguous);
        assert_eq!(crate::redact::redact_sql(&text, engine), format!("SELECT ? {opener} …\n+ ?;\nSELECT ?"));
    }
}

#[test]
fn hash_comments_follow_the_engine_grammar() {
    let sql = "SELECT sample# note 'sample\n+ 2;\nSELECT 3";
    let first = "SELECT sample# note 'sample\n+ 2";
    let expected = vec!["SELECT sample# note 'sample\n+ 2;", "SELECT 3"];
    for engine in [Engine::Clickhouse, Engine::Mysql] {
        assert_eq!(
            f60_statement_texts(sql, engine),
            vec![expected.clone(); engine.grammar().modes.len()],
            "{engine:?}"
        );
        assert_eq!(read_only_statement(first, engine).unwrap(), first);
        assert_eq!(engine.statement_identifier_prefix("sample# note"), Some("sample"));
        assert_eq!(crate::redact::redact_sql(sql, engine), "SELECT sample# …\n+ ?;\nSELECT ?");
        assert_eq!(
            crate::redact::redact_prose(&format!("Query `{sql}` done"), engine),
            "Query `SELECT sample# …\n+ ?;\nSELECT ?` done",
        );
        assert_eq!(
            crate::fingerprint::fingerprint(sql, engine).key,
            crate::fingerprint::fingerprint("SELECT sample + 2; SELECT 3", engine).key,
        );
    }
    assert_eq!(f60_statement_texts(sql, Engine::Postgres), [Vec::<&str>::new(), Vec::new()]);

    let bang = sql.replace("# ", "#! ");
    let first = expected[0].replace("# ", "#! ");
    assert_eq!(f60_statement_texts(&bang, Engine::Clickhouse), [vec![first.as_str(), "SELECT 3"]]);

    for hash in ["#note", "#\t"] {
        let invalid = format!("SELECT 1 {hash}; SELECT 2");
        let first = format!("SELECT 1 {hash};");
        assert_eq!(f60_statement_texts(&invalid, Engine::Clickhouse), [vec![first.as_str(), "SELECT 2"]]);
        assert_eq!(
            read_only_statement(&invalid, Engine::Clickhouse).unwrap_err().detail,
            Some(crate::ErrorDetail::Statement(StatementProblem::Multiple)),
        );
        assert_eq!(f60_statement_texts(&invalid, Engine::Mysql), vec![vec!["SELECT 1"]; 4]);
    }
    assert_eq!(f60_statement_texts("SELECT 1 #", Engine::Clickhouse), [vec!["SELECT 1 #"]]);
    assert_eq!(f60_statement_texts("SELECT 1 #", Engine::Mysql), vec![vec!["SELECT 1"]; 4]);
    assert_eq!(crate::redact::redact_sql("SELECT 1 #sample data\n+ 2", Engine::Clickhouse), "SELECT ? …\n+ ?");
    assert_eq!(crate::redact::redact_sql("SELECT @sample# note\n+ 2", Engine::Mysql), "SELECT @sample# …\n+ ?");
    let f34 = "SELECT id FROM orders# hold; ALTER ...";
    assert_eq!(read_only_statement(f34, Engine::Mysql).unwrap(), f34);
}

#[test]
fn block_comment_ends_at_the_first_close_on_sqlite() {
    let sql = "SELECT 1 /* note ' /* inner */ + 2;\nSELECT 3 -- */\n";
    let first = "SELECT 1 /* note ' /* inner */ + 2";
    let engine = Engine::Sqlite;
    assert_eq!(f60_statement_texts(sql, engine), vec![vec!["SELECT 1 /* note ' /* inner */ + 2;", "SELECT 3"]; 2]);
    assert_eq!(read_only_statement(first, engine).unwrap(), first);
    assert_eq!(
        read_only_statement(sql, engine).unwrap_err().detail,
        Some(crate::ErrorDetail::Statement(StatementProblem::Multiple)),
    );
    assert_eq!(f60_statement_texts(sql, Engine::Postgres), vec![vec!["SELECT 1"]; 2]);
    assert!(read_only_statement(sql, Engine::Postgres).is_ok());

    let overlap = "SELECT 1 /* note ' /*/ + 2;\nSELECT 3";
    let expected = vec!["SELECT 1 /* note ' /*/ + 2;", "SELECT 3"];
    assert_eq!(f60_statement_texts(overlap, Engine::Mysql), vec![expected.clone(); 4]);
    assert_eq!(f60_statement_texts(overlap, engine), [expected.clone(), expected]);
    assert_eq!(f60_statement_texts(overlap, Engine::Postgres), [Vec::<&str>::new(), Vec::new()]);
    assert!(read_only_statement("SELECT 1 /* note */ + 2", Engine::Mysql).is_ok());
    let executable = read_only_statement("SELECT 1 /*!80000 + 2 */", Engine::Mysql).unwrap_err();
    assert_eq!(
        executable.detail,
        Some(crate::ErrorDetail::Statement(StatementProblem::Lexical(LexError::ExecutableComment)))
    );
    assert_eq!(crate::redact::redact_sql(first, engine), "SELECT ? /* … */ + ?");
    assert_eq!(
        crate::redact::redact_prose(&format!("Query `{first}` done"), engine),
        "Query `SELECT ? /* … */ + ?` done"
    );
    assert_eq!(crate::redact::redact_sql("SELECT /*+ note /* sample */ 1", engine), "SELECT /* … */ ?");
    assert_eq!(
        crate::fingerprint::fingerprint(first, engine).key,
        crate::fingerprint::fingerprint("SELECT 1 + 2", engine).key
    );
    assert!(read_only_statement("SELECT 1 /* note", engine).is_err());
}

#[test]
fn clickhouse_native_quotes_keep_comment_openers_in_their_tokens() {
    let engine = Engine::Clickhouse;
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
        (single.map(|sql| f60_statement_texts(sql, engine)), multiple.map(|sql| check(sql, engine).problem_kind),),
        (single.map(|sql| vec![vec![sql]]), multiple.map(|_| Some(StatementProblem::Multiple))),
    );
}

#[test]
fn sqlite_parameter_suffixes_keep_comment_openers_in_their_tokens() {
    let engine = Engine::Sqlite;
    for sql in
        ["SELECT $arg(--note), 2", "SELECT @arg::part(/*note), 2", "SELECT :arg(--note), 2", "SELECT #arg(--note), 2"]
    {
        assert_eq!(f60_statement_texts(sql, engine), vec![vec![sql]; engine.grammar().modes.len()], "{sql}");
    }
}

#[test]
fn native_quote_boundaries_keep_archive_values_opaque() {
    let engine = Engine::Clickhouse;
    let single = "SELECT ‘a//sample’, $1$a# sample$1$, 2";
    assert_eq!(crate::redact::redact_sql(single, engine), "SELECT …, '?', ?");
    assert_eq!(
        crate::fingerprint::fingerprint(single, engine).key,
        crate::fingerprint::fingerprint("SELECT 'a', 'b', 2", engine).key,
    );
    let name = "SELECT 1 AS “a//sample”, 2";
    assert_eq!(crate::redact::redact_sql(name, engine), "SELECT ? AS …, ?");
    assert_eq!(crate::redact::redact_prose(&format!("Query `{name}` done"), engine), "Query `SELECT ? AS …, ?` done",);
    assert_eq!(engine.statement_identifier_prefix("“sample”"), None);
    assert!(engine.catalog_identifier_parts("“sample”").is_none());
    assert!(tables_in("SELECT * FROM sample.“other”", engine).is_empty());
    assert_eq!(tables_in("SELECT * FROM sample AS “other”, second", engine), ["sample", "second"]);
    assert!(!reads_only("SELECT “sample”(1)", engine));
    assert_eq!(
        check("SELECT ‘unclosed", engine).problem_kind,
        Some(StatementProblem::Lexical(LexError::UnclosedQuote)),
    );
    let sqlite = Engine::Sqlite;
    assert_eq!(crate::redact::redact_sql("SELECT #arg(--sample), 2", sqlite), "SELECT …, ?");
}

#[test]
fn continued_escape_strings_keep_the_escape_mode() {
    let sql = "SELECT E'a' -- note\n'b\\' -- sample', 2";
    for engine in [Engine::Postgres, Engine::Yugabyte] {
        assert_eq!(f60_statement_texts(sql, engine), [vec![sql], vec![sql]]);
        assert_eq!(crate::redact::redact_sql(sql, engine), "SELECT E'?', ?");
        let glued = "SELECT 1#E'a' -- note\n'b\\' -- sample', 2";
        assert_eq!(f60_statement_texts(glued, engine), [vec![glued], vec![glued]]);
    }
}

#[test]
fn escape_strings_do_not_continue_across_spaces_or_block_comments() {
    for engine in [Engine::Postgres, Engine::Yugabyte] {
        for gap in [" ", " /* note */\n", "\n/* note */ "] {
            let sql = format!("SELECT E'a'{gap}'b', 2");
            assert_eq!(super::lexer::literal_fragments(&sql, engine), Some(vec!["E'a'", "'b'"]), "{engine:?}: {sql:?}");
        }
    }
}

#[test]
fn comment_boundaries_match_the_conformance_table() {
    fn spans(sql: &str, engine: Engine, expected: &[&str]) {
        assert_eq!(
            f60_statement_texts(sql, engine),
            vec![expected.to_vec(); engine.grammar().modes.len()],
            "{engine:?}: {sql:?}",
        );
    }

    let clickhouse = Engine::Clickhouse;
    for (sql, expected) in [
        ("//x\nSELECT 1", "SELECT 1"),
        ("SELECT 1 AS v//x\n", "SELECT 1 AS v"),
        ("SELECT 1//x\n+2", "SELECT 1//x\n+2"),
        ("SELECT 1+//x\n2", "SELECT 1+//x\n2"),
        ("SELECT 1 //", "SELECT 1"),
        ("///x\nSELECT 1", "SELECT 1"),
    ] {
        spans(sql, clickhouse, &[expected]);
    }
    for engine in Engine::ALL {
        if engine != clickhouse {
            spans("SELECT 1 // x", engine, &["SELECT 1 // x"]);
        }
        for sql in ["SELECT 'a//# /*b*/ -- c'", "SELECT \"a//# /*b*/ -- c\"", "SELECT 'a\rb' /* a\rb */"] {
            spans(sql, engine, &[sql.strip_suffix(" /* a\rb */").unwrap_or(sql)]);
        }
        spans("SELECT 1 -- /*x*/\n+2", engine, &["SELECT 1 -- /*x*/\n+2"]);
        spans("SELECT 1 /* -- x\n # x // x */ +2", engine, &["SELECT 1 /* -- x\n # x // x */ +2"]);
        for sql in ["SELECT 1 /* x", "SELECT 1 /*", "SELECT 1 /*/"] {
            assert_eq!(check(sql, engine).problem_kind, Some(StatementProblem::Lexical(LexError::UnclosedComment)));
        }
        for sql in ["SELECT 1 /**/", "SELECT 1 /***/"] {
            spans(sql, engine, &["SELECT 1"]);
        }
        let grammar = engine.grammar();
        if grammar.nested_block_comments {
            spans("SELECT 1 /*//*/ +2", engine, &[]);
            spans("SELECT 1 /* a /* b */ +2 */", engine, &["SELECT 1"]);
        } else {
            spans("SELECT 1 /*//*/ +2", engine, &["SELECT 1 /*//*/ +2"]);
            spans("SELECT 1 /* a /* b */ +2 */", engine, &["SELECT 1 /* a /* b */ +2 */"]);
        }
        if grammar.accept_backtick_identifiers {
            let sql = "SELECT `a//# /*b*/ -- c`";
            spans(sql, engine, &[sql]);
        }
        if grammar.accept_bracket_identifiers {
            let sql = "SELECT [a//# /*b*/ -- c]";
            spans(sql, engine, &[sql]);
        }
        if matches!(engine, Engine::Postgres | Engine::Yugabyte | Engine::Clickhouse) {
            let sql = "SELECT $tag$a//# /*b*/ -- c$tag$";
            spans(sql, engine, &[sql]);
        }
        let line_openers: &[&str] = match engine {
            Engine::Clickhouse => &["--", "#", "//"],
            Engine::Mysql => &["--", "#"],
            _ => &["--"],
        };
        for opener in line_openers {
            for c in ['\x0c', '\x0b', '\u{0085}', '\u{2028}'] {
                spans(&format!("SELECT 1 {opener} x{c}; SELECT 2"), engine, &["SELECT 1"]);
            }
            let crlf = format!("SELECT 1 {opener} x\r\n+2");
            spans(&crlf, engine, &[&crlf]);
            for end in ["\r", "\r+2", "\r\r\n+2"] {
                let sql = format!("SELECT 1 {opener} x{end}");
                if matches!(engine, Engine::Clickhouse | Engine::Mysql | Engine::Sqlite) {
                    assert_eq!(
                        check(&sql, engine).problem_kind,
                        Some(StatementProblem::Lexical(LexError::UnusualWhitespace)),
                        "{engine:?}: {sql:?}",
                    );
                    spans(&sql, engine, &[]);
                } else if end == "\r" {
                    spans(&sql, engine, &["SELECT 1"]);
                } else {
                    spans(&sql, engine, &[&sql]);
                }
            }
        }
        if !matches!(engine, Engine::Clickhouse | Engine::Mysql) {
            spans("SELECT 1 # 2", engine, &["SELECT 1 # 2"]);
        }
    }

    for engine in [Engine::Postgres, Engine::Yugabyte, Engine::Mssql] {
        spans("--x\rSELECT 1", engine, &["SELECT 1"]);
        spans("SELECT 1--x\r+2", engine, &["SELECT 1--x\r+2"]);
        spans("SELECT 1+--x\r\n2", engine, &["SELECT 1+--x\r\n2"]);
        spans("SELECT 1 --", engine, &["SELECT 1"]);
    }
    for engine in [clickhouse, Engine::Mysql] {
        spans("# x\nSELECT 1", engine, &["SELECT 1"]);
    }
    for suffix in [" x", "\tx", "!x", "letter", "#x", "\n", ""] {
        for (prefix, code) in
            [("", ""), ("SELECT 1", "SELECT 1"), ("SELECT 1 AS v", "SELECT 1 AS v"), ("SELECT 'a'", "SELECT 'a'")]
        {
            let sql = format!("{prefix}#{suffix}");
            if code.is_empty() {
                spans(&sql, Engine::Mysql, &[]);
            } else {
                spans(&sql, Engine::Mysql, &[code]);
            }
        }
        for prefix in ["SELECT 1 ", "SELECT 1 AS v"] {
            let sql = format!("{prefix}#{suffix}");
            let expected = if suffix.starts_with([' ', '!']) { prefix.trim_end() } else { sql.trim_end() };
            spans(&sql, clickhouse, &[expected]);
        }
    }
    for (engine, opener) in [(Engine::Clickhouse, "# "), (Engine::Clickhouse, "//"), (Engine::Mysql, "#")] {
        let sql = format!("SELECT 1+{opener}x '--\n2");
        spans(&sql, engine, &[&sql]);
        let sql = format!("SELECT 1 {opener} /*x*/\n+2");
        spans(&sql, engine, &[&sql]);
    }
    let sql = "SELECT 1 // \"left\\\"\n; SELECT 2 // \"--\"";
    spans(sql, clickhouse, &["SELECT 1 // \"left\\\"\n;", "SELECT 2"]);
    assert_eq!(check(sql, clickhouse).problem_kind, Some(StatementProblem::Multiple));
}

#[test]
fn archive_quote_lookahead_keeps_ambiguous_literal_bytes_masked() {
    let cases = [
        (Engine::Clickhouse, "SELECT 'a\\' F60_SENTINEL // rest' AS \"col'part\"\n, 'ok'"),
        (Engine::Mysql, "SELECT 'a\\' F60_SENTINEL # rest' AS `col'part`\n, 'ok'"),
        (Engine::Postgres, "SELECT 'a\\' F60_SENTINEL -- rest' AS \"col'part\"\n, 'ok'"),
    ];
    assert_eq!(
        cases.map(|(engine, sql)| crate::redact::redact_sql(sql, engine)),
        ["SELECT '?' AS \"col'part\"\n, '?'", "SELECT '?' AS `col'part`\n, '?'", "SELECT '?' AS \"col'part\"\n, '?'"],
    );
}

#[test]
fn overlapping_comment_openers_stay_masked() {
    let sql = "SELECT 1 /*+ F60_SENTINEL /*/ + 2";
    assert_eq!(crate::redact::redact_sql(sql, Engine::Sqlite), "SELECT ? /* … */ + ?");
    assert_eq!(
        crate::redact::redact_prose(&format!("Query `{sql}` done"), Engine::Sqlite),
        "Query `SELECT ? /* … */ + ?` done",
    );
}

#[test]
fn overlapping_comment_openers_prevent_predicate_equivalence() {
    assert!(!same_predicate(Engine::Sqlite.grammar(), "x /* a /*/ = 1", "x = 1"));
}

#[test]
fn grammar_facts_preserve_read_admission() {
    use crate::{ErrorCode, ErrorDetail};

    fn refuse(
        engine: Engine,
        sql: &str,
        code: ErrorCode,
        problem: Option<StatementProblem>,
        message: &str,
        hint: Option<&str>,
    ) {
        let error = read_only_statement(sql, engine).expect_err("statement must be refused");
        assert_eq!(
            (error.code, error.detail, error.message.as_str(), error.hint.as_deref()),
            (code, problem.map(ErrorDetail::Statement), message, hint),
            "{engine:?} · {sql:?}",
        );
        assert!(!reads_only(sql, engine), "{engine:?} · {sql:?}");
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

    crate::i18n::scope("en", || {
        for engine in Engine::ALL {
            let sql = "SELECT ';' /* ; hidden in comment */";
            assert_eq!(read_only_statement(sql, engine).unwrap(), sql, "{engine:?}");
            not_read(engine, "SELECT id INTO archived_orders FROM orders");
            multiple(engine, "SELECT ';'; /* commentary */ SELECT 2");
            lex(
                engine,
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
            Engine::Mssql,
            "SELECT [a;b] FROM orders PRINT 'notice'",
            ErrorCode::InvalidInput,
            Some(StatementProblem::Multiple),
            "This text holds more than one statement",
            Some(
                "SQL Server reads `PRINT` here as the start of another statement. Run or explain one statement at a time.",
            ),
        );
        refuse(
            Engine::Mssql,
            "SELECT id FROM orders FOR UPDATE",
            ErrorCode::InvalidInput,
            Some(StatementProblem::Multiple),
            "This text holds more than one statement",
            Some(
                "SQL Server reads `UPDATE` here as the start of another statement. Run or explain one statement at a time.",
            ),
        );
        for engine in [Engine::Postgres, Engine::Yugabyte] {
            multiple(engine, r"SELECT 'a\'; SELECT 2; -- '");
            multiple(engine, "SELECT 1 # 2; SELECT 3");
        }
        for engine in [Engine::Postgres, Engine::Yugabyte, Engine::Clickhouse] {
            let sql = "SELECT $$; SELECT 2$$";
            assert_eq!(read_only_statement(sql, engine).unwrap(), sql);
            multiple(engine, "SELECT $test$; SELECT 2$test$; SELECT 3");
            lex(
                engine,
                "SELECT $$unclosed; SELECT 2",
                LexError::UnclosedDollarQuote,
                "A $$-quoted string is never closed",
            );
        }
        multiple(Engine::Mysql, r"SELECT 'a\'; SELECT 2; -- '");
        multiple(Engine::Mysql, r#"SELECT "a\"; SELECT 2; -- ""#);
        multiple(Engine::Mysql, "SELECT 1--1; SELECT 2");
        multiple(Engine::Mysql, "SELECT 1 /* outer /* inner */ ; SELECT 2");
        lex(
            Engine::Mysql,
            r"SELECT 'a\'; SELECT 2; SELECT '",
            LexError::UnclosedQuote,
            "A quoted string or name is never closed",
        );
        for sql in ["SELECT 1 /*!80000 ; SELECT 2 */", "SELECT 1 /*M!100000 ; SELECT 2 */"] {
            lex(Engine::Mysql, sql, LexError::ExecutableComment, "Executable comments (/*! … */) aren't allowed here");
        }
        multiple(Engine::Sqlite, "SELECT `a;b` FROM orders; SELECT 2");
        not_read(Engine::Sqlite, "EXPLAIN QUERY PLAN PRAGMA query_only");
    });
}
