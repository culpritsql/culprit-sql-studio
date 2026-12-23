use super::*;
use culprit_model::dialect::{
    Backslash, DashCommentRule, DollarQuote, DoubleQuote, HashLineComment, IdentifierQuote, LineCommentEnd,
    PredicateCase, PreviewLimit, SettingTextLiteral, SqlMode,
};

static TEST_GRAMMAR: GrammarProfile = GrammarProfile {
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
        tables: vec![("app", "'real_table'")],
        ..CatalogNameEvidence::linked(&[], &[])
    };
    let mut verified_subject = Subject { kind: SubjectKind::Table, name: "app.'real_table'".into() };
    let mut verified_facts = FindingFacts { table: Some("app.'real_table'".into()), ..Default::default() };
    redact_display_names(&mut verified_subject, &mut verified_facts, Some(&catalog), &[&TEST_GRAMMAR]);
    assert_eq!(verified_subject.name, "app.'real_table'");
    assert_eq!(verified_facts.table.as_deref(), Some("app.'real_table'"));
}

#[test]
fn tampered_orphaned_recorded_messages_are_cleared_on_redaction_r44b_h9() {
    use culprit_check_kit::test_support::{profile::engine, unworded_finding};
    use culprit_model::i18n::{Message, MessageValue};
    use culprit_model::{Fix, Metric, Unit};

    let mut tampered = unworded_finding();
    tampered.metrics = vec![Metric::new("Count", 3.0, Unit::Count)];
    tampered.facts.messages.fix_summary = Some(Message::from("CANARY_FIX_999"));
    tampered.facts.messages.verify = vec![Message::from("CANARY_VERIFY_999")];
    tampered.facts.messages.metric_texts.insert(0, MessageValue::Text("CANARY_TEXTLESS_METRIC_999".into()));
    tampered.facts.messages.metric_texts.insert(5, MessageValue::Text("CANARY_OOB_METRIC_999".into()));

    redact_finding_text(&mut tampered, |f| f, &[&TEST_GRAMMAR], None, &|_| None, engine().spec());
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
    let mut a2 = unworded_finding();
    a2.fix = Some(Fix { summary: deadlock_fix.render(), sql: None, cost: None });
    a2.verify = vec![last_run_verify.render(), deadlock_verify.render()];
    a2.facts.messages.fix_summary = Some(deadlock_fix);
    a2.facts.messages.verify = vec![last_run_verify, deadlock_verify, Message::from("CANARY_TRAILING_VERIFY_999")];

    redact_finding_text(&mut a2, |f| f, &[&TEST_GRAMMAR], None, &|_| None, engine().spec());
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
