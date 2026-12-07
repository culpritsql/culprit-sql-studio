//! Portable plan presentation redaction under the selected grammar.

use culprit_model::plan::{PlanNode, PortablePlan as Plan};
use culprit_model::{PlanPolicy, Properties, dialect::GrammarProfile};

pub use culprit_model::plan::is_measurement;
use culprit_model::sql::{
    redact_prose_in_mode_for_grammar, redact_sql_for_grammar, redact_strings_for_grammar, strip_database, strip_parts,
};

#[derive(Clone, Copy)]
struct PlanRedaction {
    grammar: &'static GrammarProfile,
    redact_database_qualifiers: bool,
    preserve_subplan_references: bool,
    redact_function_to_two_parts: bool,
    redact_parameter_type_schema: bool,
    redact_parameter_type: Option<fn(&str) -> Option<String>>,
}

impl PlanRedaction {
    fn from_policy(policy: PlanPolicy, redact_parameter_type: Option<fn(&str) -> Option<String>>) -> Self {
        Self {
            grammar: policy.grammar(),
            redact_database_qualifiers: policy.redact_database_qualifiers(),
            preserve_subplan_references: policy.preserve_subplan_references(),
            redact_function_to_two_parts: policy.redact_function_to_two_parts(),
            redact_parameter_type_schema: policy.redact_parameter_type_schema(),
            redact_parameter_type,
        }
    }
}

fn redact_props(props: &Properties, policy: PlanRedaction) -> Properties {
    props
        .iter()
        .map(|(k, v)| {
            (
                k.clone(),
                if is_measurement(v) {
                    v.clone()
                } else {
                    let value = redact_sql_for_grammar(v, policy.grammar);
                    if policy.redact_database_qualifiers { strip_database(&value) } else { value }
                },
            )
        })
        .collect()
}

fn redact_plan_expression(text: &str, policy: PlanRedaction) -> String {
    let mut prefix = "__culprit_plan_reference_".to_string();
    while text.contains(&prefix) {
        prefix.push('_');
    }
    let mut mapped = String::with_capacity(text.len());
    let mut rest = text;
    let mut refs = Vec::new();
    while let Some(at) = rest.find("SubPlan ") {
        let start = at + "SubPlan ".len();
        let digits = rest[start..].chars().take_while(char::is_ascii_digit).count();
        mapped.push_str(&rest[..at]);
        if digits == 0 || rest[..at].chars().last().is_some_and(|c| c.is_alphanumeric() || c == '_') {
            mapped.push_str("SubPlan ");
            rest = &rest[start..];
            continue;
        }
        let original = &rest[at..start + digits];
        let token = format!("{prefix}{}END", refs.len());
        mapped.push_str(&token);
        refs.push((token, original.to_string()));
        rest = &rest[start + digits..];
    }
    mapped.push_str(rest);
    let mut masked = redact_sql_for_grammar(&mapped, policy.grammar);
    for (token, original) in refs {
        masked = masked.replace(&token, &original);
    }
    masked
}

fn redact_plan_text(text: &str, policy: PlanRedaction) -> String {
    let redacted = if policy.preserve_subplan_references {
        redact_plan_expression(text, policy)
    } else {
        redact_sql_for_grammar(text, policy.grammar)
    };
    if policy.redact_database_qualifiers { strip_database(&redacted) } else { redacted }
}

pub fn portable(input: crate::insights::PlanInput<'_>) -> Plan {
    redact_portable_plan(input.wire(), input.policy(), None)
}

/// Redact a portable plan tree and its facts using the owner's declared policy and optional native type redactor.
pub fn redact_portable_plan(
    plan: &Plan,
    policy: PlanPolicy,
    redact_parameter_type: Option<fn(&str) -> Option<String>>,
) -> Plan {
    redact_plan_for(plan, PlanRedaction::from_policy(policy, redact_parameter_type))
}

fn redact_plan_for(plan: &Plan, policy: PlanRedaction) -> Plan {
    fn node(n: &PlanNode, policy: PlanRedaction) -> PlanNode {
        let facts = {
            let mut f = n.facts.clone();
            f.selectivity_guess =
                f.selectivity_guess.as_deref().map(|v| redact_prose_in_mode_for_grammar(v, policy.grammar, false));
            f.partition_pruning =
                f.partition_pruning.as_deref().map(|v| redact_prose_in_mode_for_grammar(v, policy.grammar, false));
            f.join_filter = f.join_filter.as_deref().map(|v| redact_plan_text(v, policy));
            f.storage = f.storage.as_deref().map(|v| redact_strings_for_grammar(v, policy.grammar));
            f.join_buffer = f.join_buffer.as_deref().map(|v| redact_strings_for_grammar(v, policy.grammar));
            f.join_buffer_join_type =
                f.join_buffer_join_type.as_deref().map(|v| redact_strings_for_grammar(v, policy.grammar));
            f.index_method = f.index_method.as_deref().map(|v| redact_strings_for_grammar(v, policy.grammar));
            f.aggregate_strategy =
                f.aggregate_strategy.as_deref().map(|v| redact_strings_for_grammar(v, policy.grammar));
            f.conditions = f.conditions.iter().map(|v| redact_plan_text(v, policy)).collect();
            f.columns_without_statistics =
                f.columns_without_statistics.iter().map(|v| redact_plan_text(v, policy)).collect();
            f.used_key_parts = f.used_key_parts.iter().map(|v| redact_plan_text(v, policy)).collect();
            f.output_columns =
                f.output_columns.as_ref().map(|values| values.iter().map(|v| redact_plan_text(v, policy)).collect());
            f.user_functions = f
                .user_functions
                .iter()
                .map(|v| {
                    let value = redact_plan_text(v, policy);
                    if policy.redact_function_to_two_parts { strip_parts(&value, 2) } else { value }
                })
                .collect();
            for c in &mut f.conversions {
                c.expression = redact_plan_text(&c.expression, policy);
                if let culprit_model::plan::PlanConversionIssue::Other(v) = &mut c.issue {
                    *v = redact_strings_for_grammar(v, policy.grammar);
                }
            }
            if let Some(culprit_model::plan::PlanParentRelationship::Other(v)) = &mut f.parent_relationship {
                *v = redact_strings_for_grammar(v, policy.grammar);
            }
            for mode in [&mut f.actual_execution_mode, &mut f.estimated_execution_mode].into_iter().flatten() {
                if let culprit_model::plan::PlanExecutionMode::Other(v) = mode {
                    *v = redact_strings_for_grammar(v, policy.grammar);
                }
            }
            f
        };
        let mut names = n.names.clone();
        if policy.redact_database_qualifiers {
            for relation in [&mut names.relation, &mut names.partition_parent].into_iter().flatten() {
                relation.catalog = None;
            }
        }
        PlanNode {
            names,
            facts,
            detail: n.detail.as_deref().map(|d| redact_plan_text(d, policy)),
            seek_predicate: n.seek_predicate.as_deref().map(|p| redact_plan_text(p, policy)),
            predicate: n.predicate.as_deref().map(|p| redact_plan_text(p, policy)),
            props: n
                .props
                .iter()
                .map(|(k, v)| (k.clone(), if is_measurement(v) { v.clone() } else { redact_plan_text(v, policy) }))
                .collect(),
            children: n.children.iter().map(|c| node(c, policy)).collect(),
            ..n.clone()
        }
    }
    let mut portable = Plan {
        view: None,
        statement: plan.statement.as_deref().map(|s| redact_sql_for_grammar(s, policy.grammar)),
        root: node(&plan.root, policy),
        props: redact_props(&plan.props, policy),
        raw: None,
        insights: None,
        ..plan.clone()
    };
    {
        let f = &mut portable.facts;
        f.flavor = f.flavor.as_deref().map(|v| redact_strings_for_grammar(v, policy.grammar));
        f.server_version = f.server_version.as_deref().map(|v| redact_strings_for_grammar(v, policy.grammar));
        f.memory_grant_warning =
            f.memory_grant_warning.as_deref().map(|v| redact_strings_for_grammar(v, policy.grammar));
        f.compiled_parameters = f.compiled_parameters.as_deref().map(|v| redact_plan_text(v, policy));
        if let Some(context) = &mut f.parameter_context {
            redact_parameter_context_for(context, policy);
        }
        for c in &mut f.conversions {
            c.expression = redact_plan_text(&c.expression, policy);
            if let culprit_model::plan::PlanConversionIssue::Other(v) = &mut c.issue {
                *v = redact_strings_for_grammar(v, policy.grammar);
            }
        }
        f.generic_plan_reason =
            f.generic_plan_reason.as_deref().map(|v| redact_prose_in_mode_for_grammar(v, policy.grammar, false));
        f.cost_basis = f.cost_basis.as_deref().map(|v| redact_prose_in_mode_for_grammar(v, policy.grammar, false));
        f.parallelism_blocker = f.parallelism_blocker.as_deref().map(|v| redact_strings_for_grammar(v, policy.grammar));
        f.optimization_early_abort =
            f.optimization_early_abort.as_deref().map(|v| redact_strings_for_grammar(v, policy.grammar));
        f.statistics_maintenance = f.statistics_maintenance.as_deref().map(|v| redact_plan_text(v, policy));
        f.virtual_indexes = f.virtual_indexes.iter().map(|v| redact_strings_for_grammar(v, policy.grammar)).collect();
    }
    if policy.redact_database_qualifiers {
        for hint in &mut portable.index_hints {
            if let Some(target) = &mut hint.target {
                target.catalog = None;
            }
        }
    }
    portable.render_recorded_messages();
    portable
}

pub fn redact_parameter_context(
    context: &mut culprit_model::plan_facts::PlanParameterContext,
    policy: PlanPolicy,
    redact_parameter_type: Option<fn(&str) -> Option<String>>,
) {
    redact_parameter_context_for(context, PlanRedaction::from_policy(policy, redact_parameter_type));
}

fn redact_parameter_context_for(context: &mut culprit_model::plan_facts::PlanParameterContext, policy: PlanRedaction) {
    culprit_model::plan::facts::redact_parameter_context(
        context,
        |name| redact_plan_text(name, policy),
        |data_type| {
            if policy.redact_parameter_type_schema {
                if let Some(redact_type) = policy.redact_parameter_type {
                    redact_type(data_type)
                } else {
                    Some(strip_parts(&redact_plan_text(data_type, policy), 1))
                }
            } else {
                Some(redact_plan_text(data_type, policy))
            }
        },
    );
}

/// Redact a raw native plan document using the engine's declared plan vocabulary: XML plans delegate to the owner's
/// XML handler, JSON and text plans use Model's portable redactors under the owner's declared vocabulary and grammar.
pub fn redact_native_for_profile(
    raw: &str,
    plan: &culprit_model::PlanProfile,
    grammar: &GrammarProfile,
    redact_xml: impl FnOnce(&str, &GrammarProfile) -> String,
) -> String {
    let trimmed = raw.trim_start_matches('\u{feff}').trim_start();
    if trimmed.starts_with('<') {
        return redact_xml(raw, grammar);
    }
    culprit_model::plan::redact_json_plan_for_profile(raw, plan, grammar)
        .unwrap_or_else(|| culprit_model::plan::redact_text_plan_for_profile(raw, plan, grammar))
}

/// Redact a raw native plan document: XML plans delegate to the owner's XML handler, JSON and text plans use Model's
/// portable redactors under the owner's grammar.
pub fn redact_native(
    raw: &str,
    grammar: &GrammarProfile,
    redact_xml: impl FnOnce(&str, &GrammarProfile) -> String,
) -> String {
    let trimmed = raw.trim_start_matches('\u{feff}').trim_start();
    if trimmed.starts_with('<') {
        return redact_xml(raw, grammar);
    }
    culprit_model::plan::redact_json_plan(raw, grammar)
        .unwrap_or_else(|| culprit_model::plan::redact_text_plan(raw, grammar))
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::dialect::{
        Backslash, DashCommentRule, DollarQuote, DoubleQuote, HashLineComment, IdentifierQuote, LineCommentEnd,
        PredicateCase, PreviewLimit, SettingTextLiteral, SqlMode,
    };
    use culprit_model::plan::{
        NodeKind, PlanFacts, PlanKind, PlanNode, PlanNodeFacts, PlanNodeNames, PlanRelationName, PortablePlan, SqlIdent,
    };
    use culprit_model::plan_facts::{
        PlanParameter, PlanParameterComparison, PlanParameterContext, PlanParameterValueState,
    };
    use culprit_model::profile::{DateCastIndexUse, PlanCatalogNumbers, PlanCoverageWording, PlanProfile};
    use culprit_model::{Dialect, EngineId, PlanQueryWork, ReadUnit};

    static TEST_ENGINE: EngineId = EngineId::from_static("portable-test");

    struct TestDialect;

    impl Dialect for TestDialect {
        fn quote(&self, ident: &str) -> String {
            TEST_GRAMMAR.quote_strict(ident)
        }
        fn drop_index(&self, _: &str, _: &str, _: &str) -> String {
            unreachable!()
        }
        fn refresh_statistics(&self, _: &str) -> Option<String> {
            None
        }
        fn end_session(&self, _: &str) -> Option<String> {
            None
        }
    }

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
        dollar_quote: DollarQuote::Disabled,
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
        counter_update_last_insert_id: false,
        implicit_statement_boundary: None,
        maintenance: None,
    };

    static TEST_PLAN_PROFILE: PlanProfile = PlanProfile {
        system_relation: |_, _, _| false,
        catalog_numbers: PlanCatalogNumbers { logical_table_row_estimates: false, parallel_settings: None },
        plan_work_threshold: |_| None,
        infer_unqualified_catalog_objects: false,
        date_cast_index_use: DateCastIndexUse::TreatAsWrapped,
        parallel_worker_rows: None,
        plan_export_flavor_labels: &[],
        coverage_wording: PlanCoverageWording { generic_override: None, regular: None },
        leading_wildcard_advice: None,
        non_sargable_advice: |_| String::new(),
        statistics_advice: None,
        spill_advice: None,
        query_work: &PlanQueryWork::NONE,
        unsupported_format: None,
        deadlock_retry_detail: None,
        deadlock_limitation: None,
        dialect: &TestDialect,
        parent_advice_kinds: &[],
        table_dialects: &[],
        native_plan_extension: None,
        native_plan_save_label: "core.engines.refusal.cant",
        native_plan_save_hint: "core.engines.refusal.cant",
        at_prefixed_compiled_parameters: false,
        primary_key_size_note: None,
        distributed_query_workers: false,
        plans_may_be_generic: false,
        plan_omits_filter_predicates: true,
        supports_plan_trigger_timings: false,
        deadlock_key_lookup_uses_rcsi: false,
        deadlock_write_lock_hint_sql: "",
        has_uncosted_plan_sort_and_temp_steps: false,
        supports_memory_grant_feedback: false,
        nested_loop_conditions_support_cross_join_inference: false,
        redact_database_qualifiers: true,
        preserve_subplan_references: true,
        redact_function_to_two_parts: true,
        redact_parameter_type_schema: true,
        redact_xml_plan: false,
        plan_operators: &["Index Scan", "Seq Scan", "Filter", "Nested Loop", "Sort"],
        plan_text_labels: &["Filter", "Index Cond"],
        plan_text_measures: &[],
        plan_trailing_metric_keys: &["cost", "rows", "width", "time", "loops"],
        plan_json_keys: &[],
        plan_json_enums: &[],
        plan_prop_keys: &[
            ("Rows", culprit_model::plan::plan_redaction_codes::PROP_METRIC),
            ("Filter", culprit_model::plan::plan_redaction_codes::PROP_EXPR),
        ],
        plan_prop_enums: &[],
        plan_fact_enums: &[],
        plan_fact_catalog_keys: &[],
    };

    fn test_policy() -> PlanPolicy {
        PlanPolicy {
            id: &TEST_ENGINE,
            grammar: &TEST_GRAMMAR,
            plan: &TEST_PLAN_PROFILE,
            products: &[],
            label: "Portable Test",
            native_plan_extension: Some("json"),
            preserves_generated_index_name_case: false,
            requires_sharding_for_index_catalog: false,
            read_unit: ReadUnit::Pages,
            read_per_run_key: "blocks",
            monitoring_markers: &[],
            monitoring_prefixes: &[],
            monitoring_relation_prefix: None,
            monitoring_relations: &[],
            system_databases: &[],
        }
    }

    #[test]
    fn portable_plan_redaction_preserves_subplan_refs_strips_catalogs_and_uses_custom_type_redactor() {
        let mut root = PlanNode {
            id: 0,
            names: PlanNodeNames {
                relation: Some(PlanRelationName {
                    catalog: Some(SqlIdent::new("private_db").unwrap()),
                    schema: Some(SqlIdent::new("app").unwrap()),
                    relation: SqlIdent::new("orders").unwrap(),
                }),
                ..Default::default()
            },
            op: "Index Scan".into(),
            kind: NodeKind::Scan,
            detail: None,
            object: None,
            index: None,
            seek_predicate: None,
            predicate: Some("(SubPlan 1) AND status = 'PRIVATE-STATUS-CANARY' AND qty = 42".into()),
            est_rows: 10.0,
            est_executions: 1.0,
            act_rows: None,
            act_executions: None,
            rows_read: None,
            table_rows: None,
            subtree_cost: 1.0,
            self_cost: 1.0,
            act_time_ms: None,
            runtime: None,
            warnings: vec![],
            props: Properties::new(),
            facts: PlanNodeFacts::default(),
            children: vec![],
        };
        root.props.insert("Rows".into(), "1200".into());
        root.props.insert("Filter".into(), "email = 'secret@example.test'".into());
        let plan = PortablePlan {
            engine: TEST_ENGINE.clone(),
            kind: PlanKind::Estimated,
            statement: Some("SELECT id FROM orders WHERE token = 'SECRET-SQL-CANARY'".into()),
            total_cost: 1.0,
            root,
            warnings: vec![],
            index_hints: vec![],
            props: Properties::new(),
            facts: PlanFacts {
                parameter_context: Some(PlanParameterContext {
                    retrieved_from_cache: Some(true),
                    parameters: vec![PlanParameter {
                        name: Some("@tenant".into()),
                        data_type: Some("private_db.app.TenantType".into()),
                        compiled: PlanParameterValueState::Recorded,
                        runtime: PlanParameterValueState::Recorded,
                        comparison: PlanParameterComparison::DifferentRepresentation,
                        integer_values_equal: Some(false),
                    }],
                    uses: vec![],
                    issues: vec![],
                }),
                ..Default::default()
            },
            raw: Some("EXPLAIN SELECT 'SECRET-RAW'".into()),
            insights: None,
            view: None,
        };

        let redacted = redact_portable_plan(&plan, test_policy(), Some(|_| Some("[app].[TenantType]".into())));
        assert_eq!(redacted.statement.as_deref(), Some("SELECT id FROM orders WHERE token = '?'"));
        assert!(redacted.raw.is_none());
        assert_eq!(redacted.root.predicate.as_deref(), Some("(SubPlan 1) AND status = '?' AND qty = ?"));
        assert_eq!(redacted.root.names.relation.as_ref().unwrap().catalog, None);
        assert_eq!(redacted.root.props.get("Rows").map(String::as_str), Some("1200"));
        assert_eq!(redacted.root.props.get("Filter").map(String::as_str), Some("email = '?'"));
        let param = &redacted.facts.parameter_context.as_ref().unwrap().parameters[0];
        assert_eq!(param.data_type.as_deref(), Some("[app].[TenantType]"));
        assert_eq!(param.integer_values_equal, None);
        let wire = serde_json::to_string(&redacted).unwrap();
        for canary in ["PRIVATE-STATUS-CANARY", "secret@example.test", "SECRET-SQL-CANARY", "SECRET-RAW", "private_db"]
        {
            assert!(!wire.contains(canary), "leaked {canary}: {wire}");
        }
    }

    #[test]
    fn redact_native_routes_xml_to_callback_and_redacts_json_and_text_with_grammar() {
        let xml = redact_native("<Plan><Stmt val='secret'/></Plan>", &TEST_GRAMMAR, |raw, _| {
            assert!(raw.starts_with("<Plan>"));
            "<Plan redacted='true'/>".into()
        });
        assert_eq!(xml, "<Plan redacted='true'/>");

        let json = redact_native(r#"{"Filter":"code = 'SECRET-JSON'","Rows":10}"#, &TEST_GRAMMAR, |_, _| {
            panic!("JSON must not invoke XML callback")
        });
        assert!(!json.contains("SECRET-JSON"));
        assert!(json.contains("10"));

        let text = redact_native("Seq Scan on orders (filter: email = 'SECRET-TEXT')", &TEST_GRAMMAR, |_, _| {
            panic!("text must not invoke XML callback")
        });
        assert!(!text.contains("SECRET-TEXT"));
    }

    #[test]
    fn props_require_declared_metric_key_and_redact_by_key_role() {
        let mut root = PlanNode {
            id: 0,
            names: PlanNodeNames::default(),
            op: "Index Scan".into(),
            kind: NodeKind::Scan,
            detail: None,
            object: None,
            index: None,
            seek_predicate: None,
            predicate: None,
            est_rows: 10.0,
            est_executions: 1.0,
            act_rows: None,
            act_executions: None,
            rows_read: None,
            table_rows: None,
            subtree_cost: 1.0,
            self_cost: 1.0,
            act_time_ms: None,
            runtime: None,
            warnings: vec![],
            props: Properties::new(),
            facts: PlanNodeFacts::default(),
            children: vec![],
        };
        root.props.insert("Filter".into(), "987654321".into());
        root.props.insert("Rows".into(), "1200".into());
        root.props.insert("UnknownMetric".into(), "8kB".into());
        root.props.insert("SecretNumber".into(), "987654321".into());
        let mut plan_props = Properties::new();
        plan_props.insert("Filter".into(), "987654321".into());
        plan_props.insert("Rows".into(), "SELECT 'CANARY_BAD_METRIC'".into());
        plan_props.insert("UnknownPlanMetric".into(), "4MB".into());
        let plan = PortablePlan {
            engine: TEST_ENGINE.clone(),
            kind: PlanKind::Estimated,
            statement: None,
            total_cost: 1.0,
            root,
            warnings: vec![],
            index_hints: vec![],
            props: plan_props,
            facts: PlanFacts::default(),
            raw: None,
            insights: None,
            view: None,
        };
        let redacted = redact_portable_plan(&plan, test_policy(), None);
        assert_eq!(redacted.root.props.get("Filter").map(String::as_str), Some("?"));
        assert_eq!(redacted.root.props.get("Rows").map(String::as_str), Some("1200"));
        assert_eq!(redacted.root.props.get("UnknownMetric").map(String::as_str), Some("…"));
        assert_eq!(redacted.root.props.get("SecretNumber").map(String::as_str), Some("…"));
        assert_eq!(redacted.props.get("Filter").map(String::as_str), Some("?"));
        assert_eq!(redacted.props.get("Rows").map(String::as_str), Some("…"));
        assert_eq!(redacted.props.get("UnknownPlanMetric").map(String::as_str), Some("…"));
    }

    #[test]
    fn redact_plan_expression_uses_scanner_and_bounds_subplan_number() {
        let policy = PlanRedaction::from_policy(test_policy(), None);
        let expr = "(SubPlan 1) AND note = 'SubPlan 1' AND /* SubPlan 2 */ (SubPlan 987654321) AND x = 42";
        let once = redact_plan_expression(expr, policy);
        assert!(once.contains("(SubPlan 1)"), "{once}");
        assert!(once.contains("note = '?'"), "{once}");
        assert!(!once.contains("SubPlan 2"), "{once}");
        assert!(!once.contains("987654321"), "{once}");
        assert_eq!(redact_plan_expression(&once, policy), once);

        let repeated = "(SubPlan 1) AND ".repeat(2_048);
        let linear = redact_plan_expression(&repeated, policy);
        assert_eq!(linear, repeated);
    }

    #[test]
    fn plan_facts_and_node_facts_allow_list_closes_all_unstructured_strings() {
        use culprit_model::plan::{
            PlanAutomaticIndex, PlanChangedColumn, PlanConversion, PlanConversionIssue, PlanExecutionMode,
            PlanIndexColumns, PlanIndexHint, PlanParentRelationship, TriggerTiming,
        };

        let root = PlanNode {
            id: 0,
            names: PlanNodeNames {
                relation: Some(PlanRelationName {
                    catalog: Some(SqlIdent::new("CANARY_CATALOG").unwrap()),
                    schema: Some(SqlIdent::new("CANARY_SCHEMA'").unwrap()),
                    relation: SqlIdent::new("orders WHERE x = 'CANARY_REL'").unwrap(),
                }),
                index: Some(SqlIdent::new("ix; CANARY_NAMES_IDX").unwrap()),
                alias: Some(SqlIdent::new("a; CANARY_NAMES_ALIAS").unwrap()),
                partition_parent: Some(PlanRelationName {
                    catalog: Some(SqlIdent::new("CANARY_PARENT_CAT").unwrap()),
                    schema: None,
                    relation: SqlIdent::new("parent WHERE s = 'CANARY_PARENT'").unwrap(),
                }),
            },
            op: "Custom CANARY_NODE_OP".into(),
            kind: NodeKind::Scan,
            detail: None,
            object: Some("orders WHERE x = 'CANARY_NODE_OBJECT'".into()),
            index: Some("idx; CANARY_NODE_INDEX".into()),
            seek_predicate: None,
            predicate: None,
            est_rows: 10.0,
            est_executions: 1.0,
            act_rows: None,
            act_executions: None,
            rows_read: None,
            table_rows: None,
            subtree_cost: 1.0,
            self_cost: 1.0,
            act_time_ms: None,
            runtime: None,
            warnings: vec![],
            props: Properties::new(),
            facts: PlanNodeFacts {
                serial_execution_count: Some("CANARY_SERIAL_COUNT".into()),
                selectivity_guess: Some("CANARY_SELECTIVITY".into()),
                partition_pruning: Some("CANARY_PRUNING".into()),
                table_kind: Some("CANARY_TABLE_KIND".into()),
                index_method: Some("CANARY_INDEX_METHOD".into()),
                parent_relationship: Some(PlanParentRelationship::Other("CANARY_PARENT_REL".into())),
                actual_execution_mode: Some(PlanExecutionMode::Other("CANARY_ACT_MODE".into())),
                estimated_execution_mode: Some(PlanExecutionMode::Other("CANARY_EST_MODE".into())),
                storage: Some("CANARY_STORAGE".into()),
                join_buffer: Some("CANARY_JOIN_BUF".into()),
                join_buffer_join_type: Some("CANARY_JOIN_BUF_TYPE".into()),
                table_alias: Some("a WHERE x = 'CANARY_TABLE_ALIAS'".into()),
                join_filter: Some("x = 'CANARY_JOIN_FILTER'".into()),
                subplan_name: Some("SubPlan CANARY_SUBPLAN".into()),
                aggregate_strategy: Some("CANARY_AGG_STRATEGY".into()),
                table_missing: Some("missing WHERE x = 'CANARY_MISSING'".into()),
                conversions: vec![PlanConversion {
                    issue: PlanConversionIssue::Other("CANARY_NODE_CONV_ISSUE".into()),
                    expression: "x = 'CANARY_NODE_CONV_EXPR'".into(),
                }],
                possible_index_names: vec!["valid_ix".into(), "bad; CANARY_POSS_IDX".into()],
                possible_index_columns: Some(vec![PlanIndexColumns {
                    name: "bad; CANARY_POSS_COL_IX".into(),
                    columns: vec!["bad; CANARY_POSS_COL".into()],
                    hash_columns: Some(vec!["bad; CANARY_POSS_HASH".into()]),
                }]),
                table_indexes: Some(vec![PlanIndexColumns {
                    name: "valid_ix".into(),
                    columns: vec!["good_col".into(), "bad; CANARY_TBL_COL".into()],
                    hash_columns: Some(vec!["bad; CANARY_TBL_HASH".into()]),
                }]),
                automatic_index: Some(PlanAutomaticIndex {
                    table: "bad; CANARY_AUTO_TBL".into(),
                    columns: vec!["bad; CANARY_AUTO_COL".into()],
                }),
                ..Default::default()
            },
            children: vec![],
        };
        let plan = PortablePlan {
            engine: TEST_ENGINE.clone(),
            kind: PlanKind::Estimated,
            statement: None,
            total_cost: 1.0,
            root,
            warnings: vec![],
            index_hints: vec![PlanIndexHint {
                target: Some(PlanRelationName {
                    catalog: Some(SqlIdent::new("CANARY_HINT_CAT").unwrap()),
                    schema: None,
                    relation: SqlIdent::new("bad; CANARY_HINT_REL").unwrap(),
                }),
                equality: vec![SqlIdent::new("good_eq").unwrap(), SqlIdent::new("bad; CANARY_HINT_EQ").unwrap()],
                inequality: vec![SqlIdent::new("bad; CANARY_HINT_INEQ").unwrap()],
                include: vec![SqlIdent::new("bad; CANARY_HINT_INC").unwrap()],
                impact_pct: 50.0,
            }],
            props: Properties::new(),
            facts: PlanFacts {
                trigger_timings: vec![TriggerTiming {
                    name: "bad; CANARY_TRIG_NAME".into(),
                    relation: Some("bad; CANARY_TRIG_REL".into()),
                    time_ms: 1.0,
                    calls: Some(1.0),
                }],
                parallelism_blocker: Some("CANARY_PAR_BLOCKER".into()),
                optimization_early_abort: Some("CANARY_EARLY_ABORT".into()),
                server_version: Some("CANARY_SERVER_VER".into()),
                flavor: Some("CANARY_FLAVOR".into()),
                cost_basis: Some("CANARY_COST_BASIS".into()),
                generic_plan_reason: Some("CANARY_GENERIC_REASON".into()),
                statistics_maintenance: Some("CANARY_STATS_MAINT".into()),
                compiled_parameters: Some("@p1 = 'CANARY_COMPILED_PARAM'".into()),
                memory_grant_warning: Some("CANARY_MEM_WARN".into()),
                conversions: vec![PlanConversion {
                    issue: PlanConversionIssue::Other("CANARY_PLAN_CONV_ISSUE".into()),
                    expression: "y = 'CANARY_PLAN_CONV_EXPR'".into(),
                }],
                changed_columns: vec![PlanChangedColumn {
                    schema: Some(SqlIdent::new("bad; CANARY_CHG_SCH").unwrap()),
                    table: SqlIdent::new("orders").unwrap(),
                    column: SqlIdent::new("email").unwrap(),
                    data_type: "varchar(200) /* CANARY_CHG_TYPE */".into(),
                }],
                query_hash: Some("CANARY_QUERY_HASH".into()),
                query_identifier: Some("CANARY_QUERY_ID".into()),
                virtual_indexes: vec!["good_hypo".into(), "bad; CANARY_VIRT_IDX".into()],
                ..Default::default()
            },
            raw: None,
            insights: None,
            view: None,
        };

        let redacted = redact_portable_plan(&plan, test_policy(), None);
        let wire = serde_json::to_string(&redacted).unwrap();
        assert!(!wire.contains("CANARY_"), "plan tree redaction leaked canary: {wire}");
        assert_eq!(redacted.root.op, "…");
        assert_eq!(redacted.root.object, None);
        assert_eq!(redacted.root.index, None);
        assert_eq!(redacted.facts.virtual_indexes, vec!["good_hypo"]);
        assert_eq!(redacted.root.facts.possible_index_names, vec!["valid_ix"]);
        assert_eq!(redacted.index_hints[0].equality, vec![SqlIdent::new("good_eq").unwrap()]);
        let again = redact_portable_plan(&redacted, test_policy(), None);
        assert_eq!(serde_json::to_string(&again).unwrap(), wire);
    }
}
