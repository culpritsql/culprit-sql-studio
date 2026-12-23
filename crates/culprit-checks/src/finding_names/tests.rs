use super::*;
use culprit_model::dialect::{
    Backslash, DashCommentRule, DollarQuote, DoubleQuote, HashLineComment, IdentifierQuote, LineCommentEnd,
    PredicateCase, PreviewLimit, SettingTextLiteral, SqlMode,
};

static TEST_GRAMMAR: GrammarProfile = TEST_GRAMMAR_VALUE;
const TEST_GRAMMAR_VALUE: GrammarProfile = GrammarProfile {
    editor_batch_word: None,
    editor_configuration_section: None,
    strict_identifier_quote: IdentifierQuote::DoubleQuoteDoubling,
    modes: &[
        SqlMode { backslash: Backslash::Literal, double_quote: DoubleQuote::Identifier },
        SqlMode { backslash: Backslash::Literal, double_quote: DoubleQuote::String },
    ],
    default_double_quote: DoubleQuote::Identifier,
    default_string_backslash_escapes: false,
    ansi_quotes_sql_mode: false,
    accept_bracket_identifiers: false,
    accept_backtick_identifiers: false,
    unambiguous_double_quoted_identifiers: true,
    backtick_identifier_backslash_escapes: false,
    double_quoted_identifier_backslash_escapes: false,
    reject_identifier_backslashes_for_catalog_lookup: false,
    lowercase_bare_catalog_identifiers: false,
    catalog_identifier_case_may_be_ambiguous: false,
    statement_word_extra_continue: b"",
    predicate_case: PredicateCase::FoldAll,
    bare_predicate_keywords: &[],
    reserved_identifiers: &[],
    regular_identifier: culprit_model::dialect::RegularIdentifier::ASCII_WORD,
    dollar_quote: DollarQuote::Disabled,
    as_dollar_routine_bodies: false,
    unicode_quotes: None,
    parenthesized_parameter_prefixes: b"",
    e_prefixed_string_escapes: false,
    escape_string_continuation_space: b"",
    hash_line_comment: HashLineComment::Disabled,
    slash_line_comments: false,
    line_comment_end: LineCommentEnd::Lf,
    read_dash_comment: DashCommentRule::Always,
    span_dash_comment: DashCommentRule::Always,
    nested_block_comments: false,
    executable_comments: false,
    unclosed_quote_after_separator_is_error: false,
    fingerprint_named_parameters: b"",
    fingerprint_dollar_number_parameters: false,
    fingerprint_fold_unary_sign: true,
    fingerprint_interval_unit_prefix: None,
    insert_format_has_raw_payload: false,
    setting_text_literal: SettingTextLiteral::DoubledQuote,
    preview_limit: PreviewLimit::TrailingLimit,
    limit_offset_comma: false,
    counter_return: None,
    implicit_statement_boundary: None,
    maintenance: None,
    redact_template_leads: &[],
    redact_ddl_modifiers: &[],
    redact_parameter_header: false,
    redact_explain_forms: &[],
    redact_explain_paren_options: &[],
    redact_known_non_template_leads: &[],
    redact_batch_terminator: None,
    redact_implicit_boundary_words: &[],
    redact_implicit_boundary_exceptions: &[],
    redact_cut_clauses: &[],
    redact_external_relation_functions: &[],
    redact_parameter_markers: &[],
    redact_pattern_operators: &[],
    two_part_relation_leads_with_database: false,
    redact_two_part_builtin_qualifiers: &[],
    compilation_recheck_directive: None,
};

#[test]
fn uncorroborated_quoted_subject_and_table_names_are_masked_while_catalog_names_survive() {
    let mut subject = Subject { kind: SubjectKind::Table, name: "app.'uncorroborated'".into() };
    let mut facts = FindingFacts {
        table: Some("app.'uncorroborated'".into()),
        index_keys: vec!["'secret_col'".into()],
        ..Default::default()
    };
    redact_display_names(&mut subject, &mut facts, None, &[&TEST_GRAMMAR]);
    assert_eq!(subject.name, "…");
    assert_eq!(facts.table.as_deref(), Some("…"));
    assert_eq!(facts.index_keys, ["…"]);

    let catalog = CatalogNameEvidence {
        database: "shop",
        storage: None,
        prose_labels: Default::default(),
        query_ids: vec![],
        tables: vec![("app", "'real_table'")],
        columns: vec![],
        indexes: vec![],
        settings: vec![],
        sequences: vec![],
    };
    let mut verified_subject = Subject { kind: SubjectKind::Table, name: "app.'real_table'".into() };
    let mut verified_facts = FindingFacts { table: Some("app.'real_table'".into()), ..Default::default() };
    redact_display_names(&mut verified_subject, &mut verified_facts, Some(&catalog), &[&TEST_GRAMMAR]);
    assert_eq!(verified_subject.name, "app.'real_table'");
    assert_eq!(verified_facts.table.as_deref(), Some("app.'real_table'"));
}

#[test]
fn unknown_and_plugin_check_labels_default_to_user_source_and_mask_numbers_r43b_h1() {
    use culprit_model::finding::{Actionability, Category, Confidence, Impact, VerificationBasis};
    use culprit_model::{CheckId, FindingId, Metric, Severity, Unit};
    let mut finding = Finding {
        id: FindingId::parse("custom-plugin-check:orders").unwrap(),
        check: CheckId::parse("custom-plugin-check").unwrap(),
        category: Category::Indexes,
        severity: Severity::Medium,
        actionability: Actionability::NeedsAttention,
        confidence: Confidence::High,
        title: "Plugin title".into(),
        summary: "Plugin summary".into(),
        subject: Subject { kind: SubjectKind::Table, name: "orders".into() },
        impact: Impact { score: 1.0, label: "7 tables affected (42 ms)".into(), ..Default::default() },
        metrics: vec![Metric::new("250 rows scanned", 250.0, Unit::Count)],
        queries: vec![],
        fix: None,
        verify: vec![],
        verification_basis: VerificationBasis::Rescan,
        caveats: vec![],
        last_seen: None,
        inactive: false,
        facts: FindingFacts::default(),
    };
    redact_finding_text(&mut finding, |f| f, &[&TEST_GRAMMAR], &[&TEST_GRAMMAR], None, &TEST_GRAMMAR);
    assert_eq!(finding.impact.label, "…", "unknown/plugin check impact label must not get ProseSource::Product");
    assert_eq!(finding.metrics[0].label, "…", "unknown/plugin check metric label must not get ProseSource::Product");
    for list in [PRODUCT_IMPACT_LABEL_CHECKS, PRODUCT_KEYED_METRIC_LABEL_CHECKS, PRODUCT_UNKEYED_METRIC_LABEL_CHECKS] {
        assert!(list.windows(2).all(|w| w[0] < w[1]), "producer allowlist must be strictly sorted");
    }
    assert_eq!(impact_label_source("log-reuse-blocked"), ProseSource::User);
    assert_eq!(metric_label_source("slow-storage", "check.slow_storage.metric.native_file"), ProseSource::Engine);
    assert_eq!(metric_label_source("storage-capacity", ""), ProseSource::User);
    assert_eq!(metric_label_source("memory-queue", ""), ProseSource::User);
    assert_eq!(metric_label_source("memory-queue", "request-context:1"), ProseSource::User);
    assert_eq!(metric_label_source("heavy-query", "unregistered.fake.key"), ProseSource::User);
    assert_eq!(impact_label_source("heavy-query"), ProseSource::Product);
}

#[test]
fn tampered_orphaned_recorded_messages_are_cleared_on_redaction_r44b_h9() {
    use culprit_model::finding::{Actionability, Category, Confidence, Impact, VerificationBasis};
    use culprit_model::i18n::{Message, MessageValue};
    use culprit_model::{CheckId, FindingId, Fix, Metric, Severity, Unit};

    let mut tampered = Finding {
        id: FindingId::parse("deadlocks:counter").unwrap(),
        check: CheckId::parse("deadlocks").unwrap(),
        category: Category::Queries,
        severity: Severity::Medium,
        actionability: Actionability::NeedsAttention,
        confidence: Confidence::High,
        title: "Deadlocks recorded".into(),
        summary: "Summary".into(),
        subject: Subject { kind: SubjectKind::Database, name: "shop".into() },
        impact: Impact::default(),
        metrics: vec![Metric::new("Count", 3.0, Unit::Count)],
        queries: vec![],
        fix: None,
        verify: vec![],
        verification_basis: VerificationBasis::Rescan,
        caveats: vec![],
        last_seen: None,
        inactive: false,
        facts: FindingFacts::default(),
    };
    tampered.facts.messages.fix_summary = Some(Message::from("CANARY_FIX_999"));
    tampered.facts.messages.verify = vec![Message::from("CANARY_VERIFY_999")];
    tampered.facts.messages.metric_texts.insert(0, MessageValue::Text("CANARY_TEXTLESS_METRIC_999".into()));
    tampered.facts.messages.metric_texts.insert(5, MessageValue::Text("CANARY_OOB_METRIC_999".into()));

    redact_finding_text(&mut tampered, |f| f, &[&TEST_GRAMMAR], &[&TEST_GRAMMAR], None, &TEST_GRAMMAR);
    let debug = format!("{tampered:?}");
    assert!(!debug.contains("CANARY_FIX_999"), "orphaned fix_summary leaked: {debug}");
    assert!(!debug.contains("CANARY_VERIFY_999"), "out-of-bounds verify message leaked: {debug}");
    assert!(!debug.contains("CANARY_TEXTLESS_METRIC_999"), "orphaned metric_text leaked: {debug}");
    assert!(!debug.contains("CANARY_OOB_METRIC_999"), "out-of-bounds metric_text leaked: {debug}");
    assert!(tampered.facts.messages.fix_summary.is_none());
    assert!(tampered.facts.messages.verify.is_empty());
    assert!(tampered.facts.messages.metric_texts.is_empty());

    // Partial out-of-bounds verify alongside real A2 catalog messages: real step survives, extra entry truncated.
    let last_run_verify = culprit_model::message!(
        "check.last_actual_plans.last_query_plan_stats.verify",
        queries = culprit_model::message!("ui.common.view.queries"),
        last_run = culprit_model::message!("ui.common.last_run")
    );
    let deadlock_verify = culprit_model::message!("check.deadlocks.counter.verify");
    let deadlock_fix = culprit_model::message!("check.deadlocks.counter.fix");
    let mut a2 = Finding {
        id: FindingId::parse("deadlocks:counter").unwrap(),
        check: CheckId::parse("deadlocks").unwrap(),
        category: Category::Queries,
        severity: Severity::Medium,
        actionability: Actionability::NeedsAttention,
        confidence: Confidence::High,
        title: "Deadlocks".into(),
        summary: "Summary".into(),
        subject: Subject { kind: SubjectKind::Database, name: "shop".into() },
        impact: Impact::default(),
        metrics: vec![],
        queries: vec![],
        fix: Some(Fix { summary: deadlock_fix.render(), sql: None, cost: None }),
        verify: vec![last_run_verify.render(), deadlock_verify.render()],
        verification_basis: VerificationBasis::Rescan,
        caveats: vec![],
        last_seen: None,
        inactive: false,
        facts: FindingFacts::default(),
    };
    a2.facts.messages.fix_summary = Some(deadlock_fix);
    a2.facts.messages.verify = vec![last_run_verify, deadlock_verify, Message::from("CANARY_TRAILING_VERIFY_999")];

    redact_finding_text(&mut a2, |f| f, &[&TEST_GRAMMAR], &[&TEST_GRAMMAR], None, &TEST_GRAMMAR);
    let debug_a2 = format!("{a2:?}");
    assert!(!debug_a2.contains("CANARY_TRAILING_VERIFY_999"), "trailing verify leaked: {debug_a2}");
    assert_eq!(a2.facts.messages.verify.len(), 2);
    assert!(a2.verify[0].contains("pick \"Last run\""), "A2 Last run lost: {}", a2.verify[0]);
    assert!(
        a2.fix.as_ref().unwrap().summary.contains("Find \"deadlock detected\""),
        "A2 deadlock detected lost: {}",
        a2.fix.as_ref().unwrap().summary
    );
    assert_eq!(a2.verify[1], "Re-scan later: the counter stops growing.");
}

/// A finding about this subject, from the check that names the whole table.
fn about(kind: SubjectKind, name: &str) -> Finding<FindingFacts> {
    use crate::refine::test_support::{finding, subject};
    let mut finding = finding("heavy-query", "q1", culprit_model::finding::Category::Queries, subject(kind, name));
    finding.facts.refine_role = None;
    finding
}

/// Names that hold quoted text, so each one is hidden unless the catalog has it.
fn catalog() -> CatalogNameEvidence<'static> {
    CatalogNameEvidence {
        database: "'shop'",
        storage: None,
        prose_labels: Default::default(),
        query_ids: vec!["'q1'"],
        tables: vec![("app", "'orders'"), ("app", "'invoices'"), ("app", "customers")],
        columns: vec![("app", "'orders'", "'note'"), ("app", "'lost'", "'left'")],
        indexes: vec![("app", "'orders'", "'ix'"), ("app", "'lost'", "'ix_left'")],
        settings: vec!["'limit'"],
        sequences: vec!["'seq'", "'other_seq'"],
    }
}

fn table_ref(table: &str) -> CatalogObjectRef {
    CatalogObjectRef::Table { schema: "app".into(), table: table.into() }
}

fn index_ref(table: &str, index: &str) -> CatalogObjectRef {
    CatalogObjectRef::Index { schema: "app".into(), table: table.into(), index: index.into() }
}

fn column_ref(table: &str, column: &str) -> CatalogObjectRef {
    CatalogObjectRef::Column { schema: "app".into(), table: table.into(), column: column.into() }
}

fn subject_shown(kind: SubjectKind, name: &str, refs: &[CatalogObjectRef]) -> bool {
    let mut subject = Subject { kind, name: name.into() };
    let mut facts = FindingFacts { catalog_refs: refs.to_vec(), ..Default::default() };
    redact_display_names(&mut subject, &mut facts, Some(&catalog()), &[&TEST_GRAMMAR]);
    assert!(subject.name == name || subject.name == "…");
    subject.name == name
}

#[test]
fn a_subject_is_named_only_when_the_scan_has_it() {
    use SubjectKind::{Database, Index, Query, Setting, Table};
    for (kind, known, unknown) in [
        (Query, "'q1'", "'q2'"),
        (Database, "'shop'", "'archive'"),
        (Setting, "'limit'", "'limits'"),
        (Table, "'orders'", "'order'"),
        (Table, "app.'orders'", "archive.'orders'"),
        (Index, "'ix'", "'iy'"),
        (Index, "app.'orders'.'ix'", "app.'invoices'.'ix'"),
    ] {
        assert!(subject_shown(kind, known, &[]), "{known}");
        assert!(!subject_shown(kind, unknown, &[]), "{unknown}");
    }
    let sequence = |name: &str| CatalogObjectRef::Sequence { name: name.into() };
    assert!(subject_shown(Database, "'seq'", &[sequence("'seq'")]));
    assert!(!subject_shown(Database, "'seq'", &[sequence("'other_seq'")]));
    assert!(!subject_shown(Database, "'seq'", &[]));
    assert!(!subject_shown(Database, "'gone'", &[sequence("'gone'")]));
}

/// The same name in another table is another object: a link says which one a finding means.
#[test]
fn an_index_is_named_when_its_links_agree() {
    let shown = |refs: &[CatalogObjectRef]| subject_shown(SubjectKind::Index, "'ix'", refs);
    assert!(shown(&[index_ref("'orders'", "'ix'")]));
    assert!(!shown(&[index_ref("'invoices'", "'ix'")]));
    assert!(shown(&[index_ref("'invoices'", "'iy'"), index_ref("'orders'", "'ix'")]));
    assert!(!shown(&[index_ref("'invoices'", "'iy'")]));
    assert!(shown(&[column_ref("'invoices'", "'note'")]), "a link to a column says nothing about an index");
}

/// A column is named only when it belongs to the table or index that the finding is about.
#[test]
fn a_key_column_is_named_with_its_own_table() {
    let shown = |column: &str, table: Option<&str>, index: Option<&str>, refs: &[CatalogObjectRef]| {
        let mut subject = Subject {
            kind: if index.is_some() { SubjectKind::Index } else { SubjectKind::Query },
            name: index.unwrap_or("q").into(),
        };
        let mut facts = FindingFacts {
            table: table.map(Into::into),
            index_keys: vec![column.into()],
            histogram_columns: vec![column.into()],
            catalog_refs: refs.to_vec(),
            ..Default::default()
        };
        redact_display_names(&mut subject, &mut facts, Some(&catalog()), &[&TEST_GRAMMAR]);
        assert_eq!(facts.index_keys, facts.histogram_columns);
        facts.index_keys[0] == column
    };
    let note = |table: Option<&str>, refs: &[CatalogObjectRef]| shown("'note'", table, None, refs);
    assert!(note(None, &[]));
    assert!(!shown("'notes'", None, None, &[]));
    assert!(note(None, &[column_ref("'orders'", "'note'")]));
    assert!(!note(None, &[column_ref("'invoices'", "'note'")]));
    assert!(note(None, &[column_ref("'invoices'", "'note'"), column_ref("'orders'", "'note'")]));

    assert!(note(Some("app.'orders'"), &[table_ref("'orders'")]));
    assert!(note(Some("'orders'"), &[table_ref("'orders'")]));
    assert!(!note(Some("app.'invoices'"), &[table_ref("'invoices'")]), "the finding is about another table");
    assert!(note(Some("app.'orders'"), &[table_ref("customers")]), "this link only supports the finding");
    assert!(!shown("'left'", Some("app.'lost'"), None, &[table_ref("'lost'")]), "the catalog lost this table");
    assert!(shown("'left'", Some("app.'lost'"), None, &[]));

    let under = |index: &str, refs: &[CatalogObjectRef]| shown("'note'", None, Some(index), refs);
    assert!(under("'ix'", &[index_ref("'orders'", "'ix'")]));
    assert!(under("app.'orders'.'ix'", &[index_ref("'orders'", "'ix'")]));
    assert!(!under("'ix'", &[index_ref("'invoices'", "'ix'")]));
    assert!(under("'iy'", &[index_ref("'invoices'", "'ix'")]), "a link to an index the finding isn't about");
    assert!(!shown("'left'", None, Some("'ix_gone'"), &[index_ref("'lost'", "'ix_gone'")]));
    assert!(shown("'left'", None, Some("'ix_left'"), &[index_ref("'lost'", "'ix_left'")]));
}

/// The reader sees a table by the short name its engine gives it, only once the catalog confirms the whole name.
#[test]
fn a_display_name_is_bound_to_a_catalog_row() {
    let bound = |kind: SubjectKind, name: &str, table: Option<&str>, refs: &[CatalogObjectRef]| {
        let mut catalog = CatalogNameEvidence {
            tables: vec![("app", "orders"), ("app", "invoices")],
            indexes: vec![("app", "orders", "ix"), ("app", "orders", "orders")],
            ..catalog()
        };
        let facts = FindingFacts { table: table.map(Into::into), catalog_refs: refs.to_vec(), ..Default::default() };
        catalog.bind_display_names(&Subject { kind, name: name.into() }, &facts, &TEST_GRAMMAR);
        let has = |name: &str| catalog.prose_labels.projected_display_name(name).is_some();
        (has("app.orders"), has("app.orders.ix"))
    };
    use SubjectKind::{Index, Query, Table};
    assert_eq!(bound(Table, "app.orders", None, &[]), (true, false));
    assert_eq!(bound(Table, "….orders", None, &[]), (true, false));
    assert_eq!(bound(Table, "orders", None, &[]), (false, false), "it may be in another schema");
    assert_eq!(bound(Table, "app.order", None, &[]), (false, false));
    assert_eq!(bound(Table, "archive.orders", None, &[]), (false, false));
    assert_eq!(bound(Query, "app.orders", None, &[]), (false, false));
    assert_eq!(bound(Query, "q1", Some("app.orders"), &[]), (true, false));
    assert_eq!(bound(Index, "app.orders.ix", None, &[]), (true, true));
    assert_eq!(bound(Index, "….orders.ix", None, &[]), (true, true));
    assert_eq!(bound(Index, "ix", None, &[]), (false, false));
    assert_eq!(bound(Index, "app.orders.iy", None, &[]), (false, false));
    assert_eq!(bound(Index, "app.orders.ix", None, &[index_ref("invoices", "ix")]), (false, false));
}

/// Two readers of the same text must agree on what to hide.
#[test]
fn text_is_withheld_when_two_grammars_disagree() {
    use crate::test_grammar::DOUBLE_GRAMMAR;
    let masked = |first: &'static str, second: &'static str| {
        mask_finding_text("a b", &[&TEST_GRAMMAR, &DOUBLE_GRAMMAR], |_, grammar| {
            if std::ptr::eq(grammar, &TEST_GRAMMAR) { first.into() } else { second.into() }
        })
    };
    assert_eq!(masked("a b", "a b").as_deref(), Some("a b"));
    assert_eq!(masked("a …", "a …").as_deref(), Some("a …"));
    assert_eq!(masked("a …", "a b").as_deref(), Some("a …"));
    assert_eq!(masked("a b", "… b").as_deref(), Some("… b"));
    assert_eq!(masked("a …", "… b"), None);
}

/// An engine that puts the database before the table.
static DATABASE_FIRST: GrammarProfile =
    GrammarProfile { two_part_relation_leads_with_database: true, ..TEST_GRAMMAR_VALUE };

#[test]
fn a_database_in_front_of_a_table_is_left_out() {
    let name = |owner: &GrammarProfile, kind: SubjectKind, name: &str| {
        let mut finding = about(kind, name);
        finding.facts.table = Some("shop.orders".into());
        let tables = CatalogNameEvidence { tables: vec![("shop", "orders")], query_ids: vec!["q1.a"], ..catalog() };
        redact_finding_text(&mut finding, |facts| facts, &[owner], &[owner], Some(&tables), owner);
        (finding.subject.name, finding.facts.table.unwrap())
    };
    let pair = |subject: &str, table: &str| (subject.to_owned(), table.to_owned());
    assert_eq!(name(&TEST_GRAMMAR, SubjectKind::Table, "shop.orders"), pair("shop.orders", "shop.orders"));
    assert_eq!(name(&DATABASE_FIRST, SubjectKind::Table, "shop.orders"), pair("….orders", "….orders"));
    assert_eq!(name(&DATABASE_FIRST, SubjectKind::Table, "orders"), pair("orders", "….orders"));
    assert_eq!(name(&DATABASE_FIRST, SubjectKind::Query, "q1.a"), pair("q1.a", "….orders"));
}

/// A message that was recorded for the finding is masked and said again; the text beside it isn't trusted.
#[test]
fn recorded_words_are_masked_before_they_are_said_again() {
    use culprit_model::{Fix, Metric, Unit, i18n::Message};
    let mut finding = about(SubjectKind::Query, "q1");
    (finding.title, finding.summary) = ("stale 'secret'".into(), "stale 'secret'".into());
    finding.verify = vec!["stale 'secret'".into(), "look at 'secret'".into()];
    finding.fix = Some(Fix { summary: "stale 'secret'".into(), sql: None, cost: Some("costs 'secret'".into()) });
    finding.caveats = vec!["unless 'secret'".into()];
    finding.queries = vec![culprit_model::finding::QueryRef {
        id: "q1".into(),
        plan_node: None,
        note: Some("ran for 'secret'".into()),
    }];
    let mut metric = Metric::new("Count", 3.0, Unit::Count);
    metric.text = Some("as 'secret'".into());
    finding.metrics = vec![metric];
    let messages = &mut finding.facts.messages;
    (messages.title, messages.summary) = (Some(Message::from("A title")), Some(Message::from("A summary")));
    (messages.fix_summary, messages.verify) = (Some(Message::from("A fix")), vec![Message::from("A step")]);
    redact_finding_text(&mut finding, |facts| facts, &[&TEST_GRAMMAR], &[&TEST_GRAMMAR], None, &TEST_GRAMMAR);
    assert!(!format!("{finding:?}").contains("secret"), "{finding:?}");
    assert_eq!((finding.title.as_str(), finding.summary.as_str()), ("A title", "A summary"));
    assert_eq!(finding.fix.unwrap().summary, "A fix");
    assert_eq!(finding.verify[0], "A step");
}

/// A path is a label only where the finding's own source issued one for it.
#[test]
fn a_path_in_a_label_uses_the_name_it_was_given() {
    let label = |text: &str, known: bool| {
        let mut finding = about(SubjectKind::Database, "shop");
        finding.impact.label = text.into();
        let mut names = catalog();
        if known {
            names.prose_labels.include_file(text, None);
        }
        redact_finding_text(
            &mut finding,
            |facts| facts,
            &[&TEST_GRAMMAR],
            &[&TEST_GRAMMAR],
            Some(&names),
            &TEST_GRAMMAR,
        );
        finding.impact.label
    };
    assert_eq!(label("3 runs a day", true), "3 runs a day");
    let hidden = label("/data/shop.db", true);
    assert!(!hidden.contains("/data"), "{hidden}");
}

/// Every reader that could have written a part of the finding must check it.
#[test]
fn a_finding_is_read_with_the_grammars_its_evidence_came_from() {
    use culprit_check_kit::test_support::profile::{ID, PROFILE, QUALIFIED_PROFILE};
    use culprit_model::finding::{FindingPlanChange, FindingPlanRecommendation, FindingRuntimeVariation, QueryRef};
    let roster = culprit_model::Roster::new([&PROFILE, &QUALIFIED_PROFILE], &[]).unwrap();
    type Plan = Option<(&'static culprit_model::EngineId, Option<&'static str>)>;
    static OWNER: culprit_model::EngineId = ID;
    const FROM: Plan = Some((&OWNER, Some("from")));
    const TO: Plan = Some((&OWNER, Some("to")));
    let count = |change: &dyn Fn(&mut Finding<FindingFacts>), rows: &[(&'static str, Plan, Plan)]| {
        let mut finding = about(SubjectKind::Query, "q1");
        finding.queries = vec![QueryRef { id: "q1".into(), plan_node: None, note: None }];
        finding.facts.plan_change = Some(FindingPlanChange { from: "from".into(), to: "to".into() });
        change(&mut finding);
        let queries = rows.iter().map(|&(id, current_plan, retained_plan)| FindingQueryEvidence {
            id,
            current_plan,
            retained_plan,
        });
        let mut grammars = Vec::new();
        collect_finding_evidence_grammars(&finding, &finding.facts, queries, &roster, &mut grammars).unwrap();
        grammars.len()
    };
    let both = [("q1", FROM, TO)];
    assert_eq!(count(&|_| {}, &both), 1, "its own two plans explain everything it says");
    assert_eq!(count(&|_| {}, &[("q1", FROM, TO), ("q2", None, None)]), 1, "another statement isn't part of it");
    assert_eq!(count(&|_| {}, &[("q1", FROM, None)]), 2);
    assert_eq!(count(&|_| {}, &[("q1", None, TO)]), 2);
    assert_eq!(count(&|_| {}, &[]), 2);
    assert_eq!(count(&|_| {}, &[both[0], both[0]]), 2, "two statements with one ID");
    assert_eq!(count(&|finding| finding.facts.plan_change = None, &both), 2);
    assert_eq!(count(&|finding| finding.queries[0].plan_node = Some(1), &both), 2);
    let recommended = |plan: &'static str| {
        move |finding: &mut Finding<FindingFacts>| {
            finding.facts.recommended_plan =
                Some(FindingPlanRecommendation { plan: plan.into(), cpu_saved_share: None });
        }
    };
    assert_eq!(count(&recommended("to"), &both), 1);
    assert_eq!(count(&recommended("third"), &both), 2);
    let averages = FindingRuntimeVariation::PlanAverages { faster_plan: "from".into(), slower_plan: "to".into() };
    assert_eq!(count(&|finding| finding.facts.runtime_variation = Some(averages.clone()), &both), 2);
    assert_eq!(
        count(&|finding| finding.facts.runtime_variation = Some(FindingRuntimeVariation::RuntimeTail), &both),
        1
    );
    let baseline = |query: &'static str| {
        move |finding: &mut Finding<FindingFacts>| {
            finding.facts.plan_baseline = Some(culprit_model::reports::digest::PlanBaseline {
                query: query.into(),
                mean_ms: 1.0,
                observed_until: "2026-10-11T12:00:00Z".into(),
            });
        }
    };
    let rows = [("q1", FROM, TO), ("q2", FROM, TO)];
    assert_eq!(count(&baseline("q1"), &rows), 1);
    assert_eq!(count(&baseline("q2"), &rows), 2);
    let second = |finding: &mut Finding<FindingFacts>| {
        finding.queries.push(QueryRef { id: "q2".into(), plan_node: None, note: None });
    };
    assert_eq!(count(&second, &rows), 2, "no one statement owns the plans");
}

/// The plan step that a finding points at confirms the table it reads.
#[test]
fn a_plan_step_binds_the_table_it_reads() {
    use culprit_check_kit::test_support::{
        plan_of,
        profile::{ID, PROFILE, QUALIFIED_PROFILE},
        step,
    };
    use culprit_model::{finding::QueryRef, plan::NodeKind};
    let owner = ID;
    let plan = plan_of(ID, step(NodeKind::Scan, 1.0), "app", "orders");
    let bound = |nodes: &[Option<u32>],
                 ids: &[&str],
                 engine: &culprit_model::EngineId,
                 row: Option<(&'static str, &'static str)>| {
        let mut finding = about(SubjectKind::Query, "q1");
        finding.queries =
            nodes.iter().zip(ids).map(|(&plan_node, &id)| QueryRef { id: id.into(), plan_node, note: None }).collect();
        let input = FindingProseInput {
            database: "shop",
            engine,
            redaction_stamps: None,
            deadlocks: None,
            spaces: Vec::new(),
            primary_query: Some(FindingQueryLabelInput {
                object_name: Some("app.refresh_orders"),
                plan_engine: Some(&owner),
                plan_nodes: plan.nodes(),
            }),
            lookup_table: &|_, _| row,
        };
        let labels = finding_prose_labels(&finding, &finding.facts, input, &PROFILE);
        let has = |name: &str| labels.projected_display_name(name).is_some();
        (has("app.refresh_orders"), has("app.orders"))
    };
    const ORDERS: Option<(&str, &str)> = Some(("app", "orders"));
    assert_eq!(bound(&[Some(1)], &["q1"], &owner, ORDERS), (true, true));
    assert_eq!(bound(&[Some(1), Some(1)], &["q1", "q1"], &owner, ORDERS), (true, true));
    assert_eq!(bound(&[Some(1), Some(2)], &["q1", "q1"], &owner, ORDERS), (true, false));
    assert_eq!(bound(&[Some(1), Some(1)], &["q1", "q2"], &owner, ORDERS), (false, false));
    assert_eq!(bound(&[Some(2)], &["q1"], &owner, ORDERS), (true, false));
    assert_eq!(bound(&[None], &["q1"], &owner, ORDERS), (true, false));
    assert_eq!(bound(&[], &[], &owner, ORDERS), (false, false));
    assert_eq!(bound(&[Some(1)], &["q1"], QUALIFIED_PROFILE.id, ORDERS), (true, false));
    assert_eq!(bound(&[Some(1)], &["q1"], &owner, None), (true, false));
    assert_eq!(bound(&[Some(1)], &["q1"], &owner, Some(("app", "invoices"))), (true, false));
}

/// A file keeps its label only in a finding about that very file or a part of it.
#[test]
fn a_file_label_belongs_to_its_own_finding() {
    use culprit_check_kit::test_support::profile::{ID, PROFILE};
    use culprit_model::{
        FileKind,
        resources::{FileScope, SpacePart, SpaceUsage},
    };
    let owner = ID;
    let space = SpaceUsage {
        origin: None,
        parts: vec![SpacePart { name: "/data/part.db".into(), name_token: None, bytes: 1.0 }],
        name: "/data/shop.db".into(),
        name_token: None,
        kind: FileKind::Data,
        scope: FileScope::Database,
        total_bytes: 1.0,
        used_bytes: 1.0,
        growth_enabled: None,
        limit_bytes: None,
        reuse_wait: None,
    };
    let bound = |kind: SubjectKind, name: &str| {
        let finding = about(kind, name);
        let input = FindingProseInput {
            database: "shop",
            engine: &owner,
            redaction_stamps: None,
            deadlocks: None,
            spaces: vec![&space],
            primary_query: None,
            lookup_table: &|_, _| None,
        };
        let labels = finding_prose_labels(&finding, &finding.facts, input, &PROFILE);
        ["/data/shop.db", "/data/part.db"].map(|name| labels.projected_display_name(name).is_some())
    };
    assert_eq!(bound(SubjectKind::Database, "/data/shop.db"), [true, true]);
    assert_eq!(bound(SubjectKind::Database, "/data/other.db"), [false, false]);
    assert_eq!(bound(SubjectKind::Table, "/data/shop.db"), [false, false]);
}

/// An argument that is a whole table name keeps the table and loses the database in front of it. A sentence is no name.
#[test]
fn a_recorded_table_name_loses_its_database() {
    use culprit_model::i18n::Message;
    let titled = |owner: &GrammarProfile, kind: SubjectKind, title: &str| {
        let mut finding = about(kind, "orders");
        finding.facts.messages.title = Some(Message::from(title));
        redact_finding_text(&mut finding, |facts| facts, &[owner], &[owner], None, owner);
        finding.title
    };
    use SubjectKind::{Query, Table};
    assert_eq!(titled(&DATABASE_FIRST, Table, "shop.orders"), "….orders");
    assert_eq!(titled(&DATABASE_FIRST, Query, "shop.orders"), "shop.orders");
    assert_eq!(titled(&TEST_GRAMMAR, Table, "shop.orders"), "shop.orders");
    assert_eq!(titled(&DATABASE_FIRST, Table, "look at shop.orders"), "look at shop.orders");
    assert_eq!(titled(&DATABASE_FIRST, Table, "shop.orders are locked"), "shop.orders are locked");
}

/// Words recorded for a number without words are dropped. A file's own numbers take the published file name.
#[test]
fn a_metrics_recorded_words_belong_to_its_text() {
    use culprit_model::{
        FileKind, Metric, Unit,
        i18n::MessageValue,
        resources::{FileIoContext, FileReference},
    };
    let metric = |key: &str, text: Option<&str>| {
        let mut metric = Metric::new("Files", 1.0, Unit::Count);
        metric.key = key.into();
        metric.text = text.map(Into::into);
        metric
    };
    let redacted = |change: &dyn Fn(&mut FindingFacts)| {
        let mut finding = about(SubjectKind::Database, "shop");
        finding.metrics = vec![metric("", Some("stale")), metric("", None), metric("files", Some("two"))];
        change(&mut finding.facts);
        redact_finding_text(&mut finding, |facts| facts, &[&TEST_GRAMMAR], &[&TEST_GRAMMAR], None, &TEST_GRAMMAR);
        let texts: Vec<_> = finding.metrics.into_iter().map(|metric| metric.text).collect();
        (texts, finding.facts.messages.metric_texts.into_keys().collect::<Vec<_>>())
    };
    let some = |text: &str| Some(text.to_owned());
    let (texts, recorded) = redacted(&|facts| {
        facts.messages.metric_texts =
            [0, 1, 9].into_iter().map(|at| (at, MessageValue::Text("a file".into()))).collect();
    });
    assert_eq!(texts, [some("a file"), None, some("two")]);
    assert_eq!(recorded, [0]);
    let (texts, _) = redacted(&|facts| {
        facts.storage_files = vec![FileReference {
            name: "shop.db".into(),
            name_token: None,
            kind: FileKind::Data,
            context: FileIoContext::STORAGE,
            database: None,
            scope: None,
            stats_reset: None,
            write_operation: None,
        }];
    });
    assert_eq!(texts, [some("…"), None, some("two")], "nobody published a name for this file");
}

/// A label is used for a table, an index and a file. Another subject keeps its name unless it can't be shown.
#[test]
fn a_label_replaces_only_the_names_it_was_made_for() {
    let shown = |kind: SubjectKind, name: &str| {
        let mut names = CatalogNameEvidence { database: "shop.main", query_ids: vec!["shop.main"], ..catalog() };
        names.prose_labels.include_query_object("shop.main", &DATABASE_FIRST);
        names.prose_labels.include_file("/data/shop.db", None);
        let mut subject = Subject { kind, name: name.into() };
        redact_display_names(&mut subject, &mut FindingFacts::default(), Some(&names), &[&TEST_GRAMMAR]);
        subject.name
    };
    use SubjectKind::{Database, Index, Query, Table};
    assert_eq!(shown(Table, "shop.main"), "….main");
    assert_eq!(shown(Index, "shop.main"), "….main");
    assert_eq!(shown(Database, "shop.main"), "shop.main");
    assert_eq!(shown(Query, "shop.main"), "shop.main");
    let file = shown(Database, "/data/shop.db");
    assert!(!file.contains("/data") && file != "…", "{file}");
}

/// A name the catalog doesn't have is hidden only when it could hold a value.
#[test]
fn an_unknown_name_is_hidden_only_when_it_could_hold_a_value() {
    use SubjectKind::{Query, Setting, Table};
    assert!(subject_shown(Table, "archive.orders", &[]));
    assert!(subject_shown(Setting, "unknown_limit", &[]));
    assert!(!subject_shown(Query, "order 12345", &[]), "a number in a sentence");
    assert!(!subject_shown(Table, "archive.'orders'", &[]));
}

/// The column of a finding about a table is that table's, also when only its subject names the table.
#[test]
fn a_subject_or_a_link_says_whose_column_it_is() {
    let shown = |kind: SubjectKind, name: &str, refs: &[CatalogObjectRef]| {
        let mut subject = Subject { kind, name: name.into() };
        let mut facts =
            FindingFacts { index_keys: vec!["'note'".into()], catalog_refs: refs.to_vec(), ..Default::default() };
        redact_display_names(&mut subject, &mut facts, Some(&catalog()), &[&TEST_GRAMMAR]);
        facts.index_keys[0] == "'note'"
    };
    assert!(shown(SubjectKind::Table, "app.'orders'", &[table_ref("'orders'")]));
    assert!(!shown(SubjectKind::Table, "app.'invoices'", &[table_ref("'invoices'")]));
    assert!(shown(SubjectKind::Database, "app.'invoices'", &[table_ref("'invoices'"), table_ref("'orders'")]));
    assert!(!shown(SubjectKind::Index, "'gone'", &[index_ref("'orders'", "'gone'")]), "the catalog has no such index");
}

/// A deadlock's tables are named while the report has that deadlock and covers this database.
#[test]
fn a_deadlock_names_its_tables_while_the_report_has_it() {
    use culprit_check_kit::test_support::profile::{ID, PROFILE};
    use culprit_model::{
        MeasurementScope,
        deadlock::{Deadlock, DeadlockPattern, DeadlockReport},
        finding::DashboardSignalSlot,
        plan::deadlock::DeadlockGroup,
    };
    let owner = ID;
    let named = |scope: Option<MeasurementScope>, objects: &[&str]| {
        let graph: Deadlock = serde_json::from_value(serde_json::json!({
            "id": "one", "at": null, "source": "fixture", "pattern": "cycle", "objects": objects,
            "processes": [], "resources": [], "headline": "", "explanation": "", "fixes": [],
        }))
        .unwrap();
        let report = DeadlockReport { scope, deadlocks: vec![graph], ..Default::default() };
        let mut finding = about(SubjectKind::Database, "shop");
        finding.facts.signal_slot = Some(DashboardSignalSlot::Deadlocks);
        finding.facts.deadlock_group =
            Some(DeadlockGroup { pattern: DeadlockPattern::Cycle, objects: vec!["app.orders".into()] });
        let input = FindingProseInput {
            database: "shop",
            engine: &owner,
            redaction_stamps: None,
            deadlocks: Some(&report),
            spaces: Vec::new(),
            primary_query: None,
            lookup_table: &|_, _| None,
        };
        let labels = finding_prose_labels(&finding, &finding.facts, input, &PROFILE);
        labels.projected_display_name("app.orders").is_some()
    };
    assert!(named(Some(MeasurementScope::Database), &["app.orders"]));
    assert!(!named(Some(MeasurementScope::Database), &["app.invoices"]));
    assert!(!named(Some(MeasurementScope::Server), &["app.orders"]));
    assert!(!named(None, &["app.orders"]));
}

/// A file keeps the alias that the scan itself issued. One that only looks issued proves nothing.
#[test]
fn a_file_keeps_only_an_alias_that_was_issued_for_it() {
    use culprit_check_kit::test_support::profile::{ID, PROFILE};
    use culprit_model::{
        FileKind, RedactionStamps, RedactionToken, SensitiveKind,
        resources::{FileScope, SpaceUsage},
    };
    let owner = ID;
    let token = |digit: &str| RedactionToken::parse(&format!("redacted-{}", digit.repeat(64))).unwrap();
    const RAW: &str = "/data/shop.db";
    let stamps = RedactionStamps::from_entries([((SensitiveKind::FilePath, RAW.into()), token("a"))].into());
    let bound = |subject: &str, alias: &str| {
        let space = SpaceUsage {
            origin: None,
            parts: Vec::new(),
            name: RAW.into(),
            name_token: Some(token(alias)),
            kind: FileKind::Data,
            scope: FileScope::Database,
            total_bytes: 1.0,
            used_bytes: 1.0,
            growth_enabled: None,
            limit_bytes: None,
            reuse_wait: None,
        };
        let finding = about(SubjectKind::Database, subject);
        let input = FindingProseInput {
            database: "shop",
            engine: &owner,
            redaction_stamps: Some(&stamps),
            deadlocks: None,
            spaces: vec![&space],
            primary_query: None,
            lookup_table: &|_, _| None,
        };
        let labels = finding_prose_labels(&finding, &finding.facts, input, &PROFILE);
        [RAW, token(alias).as_str()].map(|name| labels.projected_display_name(name).is_some())
    };
    assert_eq!(bound(RAW, "a"), [true, true]);
    assert_eq!(bound(RAW, "b"), [true, false]);
    assert_eq!(bound(token("a").as_str(), "a"), [true, true], "the finding already uses the alias");
    assert_eq!(bound("/data/other.db", "a"), [false, false]);
}
