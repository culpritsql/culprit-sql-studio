use crate::test_grammar::{BACKTICK_GRAMMAR, BRACKET_GRAMMAR, DOUBLE_GRAMMAR, test_grammar};
use culprit_check_kit::test_support::ScanFixture;
use culprit_model::catalog::TableStat;
use culprit_model::dialect::{DoubleQuote, HashLineComment, IdentifierQuote};
use culprit_model::finding::{Actionability, Category, Finding, FindingFacts, QueryRef, Subject, SubjectKind};
use culprit_model::plan::PortablePlan;
use culprit_model::workload::{QueryStat, Workload};
use culprit_model::{
    CheckId, EngineId, FindingId, Fix, ServerInfo, Severity, SuggestedSql,
    finding::{FindingPlanRecommendation, IndexAdviceRole},
};

use super::{
    test_support::{finding, subject},
    *,
};

#[test]
fn prose_names_lose_the_database_per_grammar() {
    assert_eq!(
        without_database(
            "CONVERT_IMPLICIT(nvarchar(200),[shop_db].[dbo].[customers].[email],0)",
            "shop_db",
            &BRACKET_GRAMMAR,
        ),
        "CONVERT_IMPLICIT(nvarchar(200),[dbo].[customers].[email],0)"
    );
    assert_eq!(without_database("[other].[dbo].[t]", "shop_db", &BRACKET_GRAMMAR), "[other].[dbo].[t]");
    assert_eq!(
        without_database(r#"scan "shop_db"."public"."orders""#, "shop_db", &DOUBLE_GRAMMAR),
        r#"scan "public"."orders""#
    );
    assert_eq!(without_database("scan `shop_db`.`orders`", "shop_db", &BACKTICK_GRAMMAR), "scan `orders`");
}

#[test]
fn creates_something_uses_grammar_aware_comments_and_fails_cautiously_over_bound() {
    let creates_something = |sql, grammar| try_creates_something(sql, grammar).unwrap();
    assert!(creates_something("CREATE INDEX ix_a ON shop.orders (id);", &DOUBLE_GRAMMAR));
    assert!(creates_something("ALTER TABLE shop.orders ADD CONSTRAINT uq UNIQUE (code);", &DOUBLE_GRAMMAR));
    assert!(!creates_something("CREATE EVENT SESSION trace_me ON SERVER ADD EVENT x;", &DOUBLE_GRAMMAR));
    assert!(!creates_something("SET lock_timeout = '2s';", &DOUBLE_GRAMMAR));
    assert!(!creates_something("/* CREATE INDEX ix_a ON shop.orders (id); */ SET x = 1;", &DOUBLE_GRAMMAR));
    assert!(!creates_something("# CREATE INDEX ix_a ON shop.orders (id);\nSET x = 1;", &BACKTICK_GRAMMAR));
    assert!(!creates_something("SELECT '-- CREATE INDEX ix_a ON shop.orders (id);';", &DOUBLE_GRAMMAR));

    let oversized = format!("CREATE INDEX ix_a ON shop.orders (id); {}", " ".repeat(MAX_REFINE_SQL_BYTES));
    assert!(oversized.len() > MAX_REFINE_SQL_BYTES);
    assert_eq!(
        try_creates_something(&oversized, &DOUBLE_GRAMMAR),
        Err(RefineLimitation::SqlTooLarge { bytes: oversized.len(), max_bytes: MAX_REFINE_SQL_BYTES }),
        "a fix is never cleared for a text nobody read"
    );
}

#[test]
fn schema_qualified_matching_and_grammar_unquoting_respect_schemas() {
    assert!(missing_index_serves_scan(&["Status".into(), "CreatedAt".into()], &["status".into()]));
    assert!(!missing_index_serves_scan(&["customer_id".into(), "status".into()], &["status".into()]));
    let parts = culprit_check_kit::sql_lint::identifier_parts_for_grammar;
    assert_eq!(parts(r#""shop"."Orders""#, &DOUBLE_GRAMMAR).unwrap(), ["shop", "Orders"]);
    assert_eq!(parts("[dbo].[Orders]", &BRACKET_GRAMMAR).unwrap(), ["dbo", "Orders"]);
    assert!(names_table_for_grammar(r#""shop"."orders""#, "shop", "orders", &DOUBLE_GRAMMAR));
    assert!(!names_table_for_grammar(r#""archive"."orders""#, "shop", "orders", &DOUBLE_GRAMMAR));

    let (server, table, workload) = statement_fixture();
    let query = &workload.queries[0];
    let tables = [table];
    let snap = RefineSnapshot::new(&server, &tables, &[], &[], None, "", Some(&workload), &[]);
    let index = TableCatalogIndex::build(snap.tables, &DOUBLE_GRAMMAR);
    assert!(snap.statements.is_history(query));
    let gone = |table: &str| {
        let sql = format!("UPDATE {table} SET state = 1");
        culprit_model::sql::write_relation_for_grammar(&sql, &DOUBLE_GRAMMAR)
            .is_some_and(|name| index.missing_relation(&server.database, &name, &DOUBLE_GRAMMAR).unwrap().is_some())
    };
    assert!(!gone("public.orders"));
    assert!(
        gone("archive.orders"),
        "schema-qualified absent table must not be masked by a same-named table in another schema"
    );
    assert!(!gone("orders"));
    assert!(!gone(r#""unclosed"#));
}

fn statement_fixture() -> (ServerInfo, TableStat, Workload) {
    let server = ServerInfo {
        engine: EngineId::from_static("fixture"),
        product: "Fixture".into(),
        version: "1.0".into(),
        edition: None,
        cloud: None,
        platform: None,
        database: "fixture".into(),
        database_size_bytes: None,
        started_at: None,
        read_only_session: false,
        capabilities: Vec::new(),
        missing: Vec::new(),
    };
    let table = TableStat {
        schema: "public".into(),
        name: "orders".into(),
        rows: Some(100.0),
        total_bytes: None,
        data_bytes: None,
        index_bytes: None,
        has_primary_key: true,
        is_heap: None,
        seq_scans: None,
        seq_rows_read: None,
        index_scans: None,
        inserts: None,
        updates: None,
        deletes: None,
        dead_rows: None,
        modifications_since_analyze: None,
        last_vacuum: None,
        last_analyze: None,
        forwarded_records: None,
        xid_age: None,
        forwarded_fetches: None,
        storage: None,
        in_row_bytes: None,
        lob_bytes: None,
        overflow_bytes: None,
        partition_of: None,
        counters_since: None,
        unfinished_index_operation: None,
        kind: None,
        definition: None,
    };
    let query = QueryStat::<PortablePlan> {
        native_identity: None,
        native_plan_identity: None,
        statement: None,
        requests: None,
        resolved_write_target: None,
        id: "q1".into(),
        query_hash: None,
        text: "UPDATE archive.orders SET x = 1".into(),
        recompile_on_execution: None,
        text_is_cut: false,
        parameters: None,
        object_name: None,
        executions: 1.0,
        total_time_ms: 100.0,
        mean_time_ms: 100.0,
        max_time_ms: None,
        stddev_time_ms: None,
        cpu_time_ms: None,
        rows: None,
        logical_reads: None,
        physical_reads: None,
        temporary_work: None,
        first_seen: None,
        last_seen: None,
        plans: Vec::new(),
        variant_family: None,
        plan: None,
        waits: Vec::new(),
        waits_coverage: None,
        trend: None,
        spread: None,
        costs: None,
        rows_affected: None,
        plan_id: None,
        plan_history: None,
    };
    let workload = Workload {
        population: None,
        population_catalog: None,
        source: "fixture".into(),
        kind: None,
        windowed: false,
        log: None,
        window_start: None,
        window_end: None,
        window_hours: Some(24.0),
        total_time_ms: 100.0,
        total_cpu_ms: None,
        recorded_totals: None,
        contributors: None,
        total_executions: 1.0,
        query_count: 1.0,
        queries: vec![query],
        timeline: None,
        untracked_time_ms: None,
        hourly_time_ms: None,
        min_logged_ms: None,
        history_inputs: Vec::new(),
        counter_set: None,
        eviction_rounds: None,
        source_label: None,
    };
    (server, table, workload)
}

#[test]
fn ambiguous_tables_are_neither_unique_write_targets_nor_absent_tables() {
    let (server, table, workload) = statement_fixture();
    let mut other = table.clone();
    other.schema = "archive".into();
    let tables = [table, other];
    let snapshot = RefineSnapshot::new(&server, &tables, &[], &[], None, "", Some(&workload), &[]);
    let index = TableCatalogIndex::build(&tables, &DOUBLE_GRAMMAR);
    assert_eq!(index.find_target("orders", &DOUBLE_GRAMMAR), None);
    assert_eq!(index.find_target("public.orders", &DOUBLE_GRAMMAR), Some(0));
    assert_eq!(index.find_target("archive.orders", &DOUBLE_GRAMMAR), Some(1));
    assert!(snapshot.statements.is_history(&workload.queries[0]));
    let target = culprit_model::sql::write_relation_for_grammar("DELETE FROM orders", &DOUBLE_GRAMMAR).unwrap();
    assert_eq!(index.missing_relation(&server.database, &target, &DOUBLE_GRAMMAR), Ok(None));
}

#[test]
fn refinement_positions_preserve_unique_queries_and_reject_ambiguous_or_missing_links() {
    let (server, _, mut workload) = statement_fixture();
    let mut later = workload.queries[0].clone();
    later.text = "SELECT 2".into();
    workload.queries.push(later);
    let mut third = workload.queries[0].clone();
    third.id = "q2".into();
    workload.queries.push(third);
    let snapshot: RefineSnapshot = RefineSnapshot::new(&server, &[], &[], &[], None, "", Some(&workload), &[]);
    assert!(!snapshot.statements.is_indexed());
    assert!(snapshot.statements.position("q1").is_none());
    assert!(snapshot.statements.is_indexed());
    assert!(snapshot.statements.query("q1").is_none());
    assert!(workload.query("q1").is_none());
    assert_eq!(snapshot.statements.position("q2"), Some(2));
    assert!(std::ptr::eq(snapshot.statements.query("q2").unwrap(), workload.query("q2").unwrap()));
    assert!(snapshot.statements.query("q3").is_none());
    assert_eq!(snapshot.statements.linked(["q2"].into_iter()).unwrap().len(), 1);
    for ids in [["q1", "q2"], ["q2", "q1"], ["q1", "q3"], ["q3", "q2"]] {
        assert!(snapshot.statements.linked(ids.into_iter()).is_none());
        assert!(snapshot.statements.share(ids.into_iter()).is_none());
        assert!(!snapshot.statements.has_index_work(ids.into_iter()));
    }
}

fn query_finding() -> Finding<FindingFacts> {
    let check_id = CheckId::parse("sample-check").unwrap();
    Finding {
        id: FindingId::new(&check_id, "s").unwrap(),
        check: check_id,
        category: Category::Indexes,
        severity: Severity::High,
        actionability: Actionability::NeedsAttention,
        confidence: culprit_model::finding::Confidence::High,
        title: String::new(),
        summary: String::new(),
        subject: Subject { kind: SubjectKind::Query, name: "q1".into() },
        impact: Default::default(),
        metrics: Vec::new(),
        queries: vec![QueryRef { id: "q1".into(), plan_node: None, note: None }],
        fix: None,
        verify: Vec::new(),
        verification_basis: Default::default(),
        caveats: Vec::new(),
        last_seen: None,
        inactive: true,
        facts: FindingFacts::default(),
    }
}

#[test]
fn a_merged_finding_keeps_the_later_run_however_the_two_times_are_spelled() {
    let (server, _, workload) = statement_fixture();
    let snapshot: RefineSnapshot = RefineSnapshot::new(&server, &[], &[], &[], None, "", Some(&workload), &[]);
    let [earlier, later] = ["2026-10-11T10:00:05Z", "2026-10-11T10:00:05.250Z"]
        .map(|at| Finding { last_seen: Some(culprit_model::UtcInstant::parse(at).unwrap()), ..query_finding() });
    for mut findings in [[earlier.clone(), later.clone()], [later, earlier]] {
        super::merge::Absorption::decide(&snapshot, &findings, 0, 1).apply_state(&mut findings);
        assert_eq!(findings[0].last_seen.as_ref().unwrap().as_str(), "2026-10-11T10:00:05.250Z");
    }
}

#[test]
fn oversized_create_statement_cannot_establish_a_creation() {
    let finding = Finding {
        fix: Some(Fix {
            summary: String::new(),
            sql: Some(culprit_model::SuggestedSql::user_statement(format!(
                "CREATE INDEX ix ON t (a); {}",
                " ".repeat(MAX_REFINE_SQL_BYTES)
            ))),
            cost: None,
        }),
        ..query_finding()
    };
    assert!(matches!(
        super::try_creates_something_for(&finding, &DOUBLE_GRAMMAR),
        Err(RefineLimitation::SqlTooLarge { .. })
    ));
}

#[test]
fn creates_something_enforces_token_cap_before_unbounded_allocation() {
    let wide_alter = format!("ALTER TABLE t {};", "ADD COLUMN c int, ".repeat(4_200));
    assert!(wide_alter.len() <= MAX_REFINE_SQL_BYTES);
    assert_eq!(
        super::try_creates_something(&wide_alter, &DOUBLE_GRAMMAR),
        Err(super::RefineLimitation::TooManyTokens { max_tokens: super::MAX_REFINE_TOKENS }),
    );
    let huge_table = "a".repeat(super::MAX_REFINE_TABLE_NAME_BYTES + 1);
    let server = ServerInfo {
        engine: EngineId::from_static("fixture"),
        product: "Fixture".into(),
        version: "1.0".into(),
        edition: None,
        cloud: None,
        platform: None,
        database: "fixture".into(),
        database_size_bytes: None,
        started_at: None,
        read_only_session: false,
        capabilities: Vec::new(),
        missing: Vec::new(),
    };
    let empty: RefineSnapshot<'_, PortablePlan, (), (), (), TableStat> =
        RefineSnapshot::new(&server, &[], &[], &[], None, "", None, &[]);
    let index = super::TableCatalogIndex::build(empty.tables, &DOUBLE_GRAMMAR);
    assert_eq!(
        index.missing_relation(
            &server.database,
            &culprit_model::PlanRelationName {
                catalog: None,
                schema: None,
                relation: culprit_model::SqlIdent::new(huge_table.clone()).unwrap()
            },
            &DOUBLE_GRAMMAR
        ),
        Err(super::RefineLimitation::TableNameTooLarge {
            bytes: huge_table.len(),
            max_bytes: super::MAX_REFINE_TABLE_NAME_BYTES,
        }),
    );
}

#[test]
fn table_absence_bounds_decoded_qualifiers_and_escaped_output_separately() {
    let index = TableCatalogIndex::from_names([("shop", "known")], &DOUBLE_GRAMMAR);
    let limit = super::MAX_REFINE_TABLE_NAME_BYTES;
    let mut name = culprit_model::PlanRelationName {
        catalog: None,
        schema: Some(culprit_model::SqlIdent::new("shop").unwrap()),
        relation: culprit_model::SqlIdent::new("x".repeat(limit - "shop.".len() + 1)).unwrap(),
    };
    assert_eq!(
        index.missing_relation("fixture", &name, &DOUBLE_GRAMMAR),
        Err(super::RefineLimitation::TableNameTooLarge { bytes: limit + 1, max_bytes: limit }),
    );
    name.schema = None;
    name.relation = culprit_model::SqlIdent::new("\"".repeat(limit / 2)).unwrap();
    assert_eq!(
        index.missing_relation("fixture", &name, &DOUBLE_GRAMMAR),
        Err(super::RefineLimitation::TableNameTooLarge { bytes: limit + 2, max_bytes: limit }),
    );
}

#[test]
fn identifier_matching_respects_grammar_case_folding_and_sensitivity() {
    let mut pg_like = test_grammar(IdentifierQuote::DoubleQuoteDoubling, false, false, HashLineComment::Disabled);
    pg_like.lowercase_bare_catalog_identifiers = true;
    pg_like.catalog_identifier_case_may_be_ambiguous = false;

    assert!(names_table_for_grammar("public.Orders", "public", "orders", &pg_like));
    assert!(!names_table_for_grammar(r#""public"."Orders""#, "public", "orders", &pg_like));
    assert!(names_table_for_grammar(r#""public"."Orders""#, "public", "Orders", &pg_like));
    let pg_names = TableCatalogIndex::from_names([("public", "Orders"), ("public", "orders")], &pg_like);
    assert_eq!(pg_names.find_target("public.Orders", &pg_like), pg_names.find_target("public.orders", &pg_like));
    assert_ne!(
        pg_names.find_target(r#""public"."Orders""#, &pg_like),
        pg_names.find_target(r#""public"."orders""#, &pg_like)
    );

    let mut ci_like = test_grammar(IdentifierQuote::BracketDoubling, true, false, HashLineComment::Disabled);
    ci_like.catalog_identifier_case_may_be_ambiguous = true;
    assert!(names_table_for_grammar("[Shop].[Orders]", "shop", "orders", &ci_like));
    let ci_names = TableCatalogIndex::from_names([("shop", "orders")], &ci_like);
    assert_eq!(ci_names.find_target("[Shop].[Orders]", &ci_like), ci_names.find_target("shop.orders", &ci_like));
}

#[test]
fn identifier_matching_uses_grammar_scanner_for_backslash_escapes_and_double_quote_mode() {
    let mut backslash_ident_grammar =
        test_grammar(IdentifierQuote::BacktickBackslash, false, true, HashLineComment::SpaceOrBang);
    backslash_ident_grammar.backtick_identifier_backslash_escapes = true;
    backslash_ident_grammar.double_quoted_identifier_backslash_escapes = true;
    backslash_ident_grammar.lowercase_bare_catalog_identifiers = false;
    backslash_ident_grammar.catalog_identifier_case_may_be_ambiguous = false;

    assert!(names_table_for_grammar(r"`db\.name`.`tbl`", "db.name", "tbl", &backslash_ident_grammar));
    assert!(names_table_for_grammar(r"`a\\`.`b`", r"a\", "b", &backslash_ident_grammar));
    assert!(names_table_for_grammar(r"`a\`b`.`tbl`", "a`b", "tbl", &backslash_ident_grammar));
    assert!(!names_table_for_grammar(r"`a\`", "a", "a", &backslash_ident_grammar));
    let names = TableCatalogIndex::from_names([("db.name", "tbl"), (r"a\", "b")], &backslash_ident_grammar);
    assert_eq!(
        names.find_target(r"`db\.name`.`tbl`", &backslash_ident_grammar),
        names.find_target(r"`db.name`.`tbl`", &backslash_ident_grammar)
    );
    assert_eq!(names.find_target(r"`a\\`.`b`", &backslash_ident_grammar), Some(1));

    let mut string_dq_grammar = test_grammar(IdentifierQuote::BacktickDoubling, false, true, HashLineComment::Always);
    string_dq_grammar.default_double_quote = DoubleQuote::String;
    string_dq_grammar.catalog_identifier_case_may_be_ambiguous = true;
    assert!(names_table_for_grammar("`shop`.`orders`", "shop", "orders", &string_dq_grammar));
    assert!(
        !names_table_for_grammar(r#""shop"."orders""#, "shop", "orders", &string_dq_grammar),
        "double quotes must not be treated as identifiers when the grammar defaults them to strings"
    );
}

/// A finding about the statements `ids`, on a query when it has no subject of its own.
fn about(kind: SubjectKind, ids: &[&str]) -> Finding {
    let mut found = finding("lock-time", "one", Category::Queries, subject(kind, "one"));
    found.queries = ids.iter().map(|id| QueryRef { id: (*id).into(), plan_node: None, note: None }).collect();
    found
}

#[test]
fn a_finding_is_about_statements_by_its_subject_or_its_checks_word() {
    let judged = |kind, ids: &[&str], dependency| {
        let mut found = about(kind, ids);
        found.facts.workload_dependency = dependency;
        about_queries(&found)
    };
    use WorkloadDependency::{CurrentStatements, Independent};
    assert!(judged(SubjectKind::Query, &["one"], None));
    assert!(!judged(SubjectKind::Table, &["one"], None));
    assert!(!judged(SubjectKind::Query, &[], None));
    assert!(!judged(SubjectKind::Query, &["one"], Some(Independent)));
    assert!(judged(SubjectKind::Table, &["one"], Some(CurrentStatements)));
    assert!(!judged(SubjectKind::Table, &[], Some(CurrentStatements)));
}

#[test]
fn an_estimate_or_another_populations_timing_does_not_explain_elapsed_time() {
    let explains = |matched: bool, change: fn(&mut FindingFacts)| {
        let mut found = about(SubjectKind::Query, &["one"]);
        change(&mut found.facts);
        !does_not_explain_elapsed_time(matched, &found)
    };
    assert!(explains(false, |_| ()));
    assert!(!explains(true, |facts| facts.cause = Some(FindingCause::Spill)));
    assert!(!explains(true, |facts| facts.refine_role = Some(FindingRole::MissingHistogram)));
    assert!(!explains(true, |facts| facts.refine_role = Some(FindingRole::StaleStats)));
    let advised = |matched, cause: Option<FindingCause>, plan: bool| {
        let mut found = about(SubjectKind::Query, &["one"]);
        found.facts.refine_role = Some(FindingRole::TuningAdvice);
        found.facts.cause = cause;
        found.facts.recommended_plan =
            plan.then(|| FindingPlanRecommendation { plan: "7".into(), cpu_saved_share: None });
        !does_not_explain_elapsed_time(matched, &found)
    };
    assert!(!advised(true, None, false));
    assert!(advised(true, None, true));
    assert!(advised(true, Some(FindingCause::ForcedPlanScan), false));
    assert!(!advised(true, Some(FindingCause::PlanCache), false));
    assert!(!advised(false, None, true));
}

/// Advice built from parts carries what it does. A statement is read for it.
#[test]
fn a_fix_creates_something_by_its_kind_its_advice_or_its_text() {
    let creates = |change: fn(&mut Finding)| {
        let mut found = about(SubjectKind::Table, &[]);
        change(&mut found);
        try_creates_something_for(&found, &DOUBLE_GRAMMAR).unwrap()
    };
    fn fix(sql: SuggestedSql) -> Option<Fix> {
        Some(Fix { summary: String::new(), sql: Some(sql), cost: None })
    }
    fn advice() -> SuggestedSql {
        let mut statement = culprit_model::AdviceSql::builder();
        statement.number(7);
        SuggestedSql::advice(statement.build())
    }
    assert!(!creates(|_| ()));
    assert!(creates(|found| found.facts.fix_kind = Some(FixActionKind::CreateIndex)));
    assert!(!creates(|found| found.facts.fix_kind = Some(FixActionKind::RefreshStatistics)));
    assert!(!creates(|found| found.fix = fix(advice())));
    assert!(creates(|found| {
        found.fix = fix(advice());
        found.facts.index_advice = Some(IndexAdviceRole::Add);
    }));
    assert!(creates(|found| found.fix = fix(SuggestedSql::user_statement("CREATE INDEX a ON b (c)"))));
    assert!(!creates(|found| found.fix = fix(SuggestedSql::user_statement("SELECT 1"))));
}

#[test]
fn altering_a_table_or_an_index_creates_only_what_it_adds_rebuilds_or_includes() {
    let creates = |sql: &str| try_creates_something(sql, &DOUBLE_GRAMMAR).unwrap();
    for sql in ["ALTER INDEX a REBUILD", "ALTER INDEX a INCLUDE (b)", "ALTER TABLE a ADD b int"] {
        assert!(creates(sql), "{sql}");
    }
    for sql in ["ALTER TABLE a DROP COLUMN b", "ALTER ROLE a ADD MEMBER b", "ANALYZE a", "ADD a TABLE"] {
        assert!(!creates(sql), "{sql}");
    }
}

#[test]
fn the_indexes_of_a_written_table_are_its_own() {
    let mut fields = None;
    ScanFixture::healthy()
        .table("orders", |_| {})
        .index("orders", "ix_day", &["day"], |_| {})
        .index("orders", "ix_elsewhere", &["day"], |index| index.schema = "archive".into())
        .index("items", "ix_item", &["item"], |_| {})
        .with(|described| fields = Some(described.clone()));
    let names: Vec<_> = WriteTarget { verb: "update", table: 0 }
        .indexes(fields.as_ref().unwrap())
        .map(|index| index.name.clone())
        .collect();
    assert_eq!(names, ["ix_day"]);
}

#[test]
fn a_sentence_joins_a_summary_after_one_space() {
    let joined = |summary: &str| {
        let mut summary = summary.to_owned();
        append_summary_parts(&mut summary, &mut Default::default(), culprit_model::i18n::Message::from("Second."));
        summary
    };
    assert_eq!(joined(""), "Second.");
    assert_eq!(joined("First."), "First. Second.");
    assert_eq!(joined("First.  \n"), "First. Second.");
}
