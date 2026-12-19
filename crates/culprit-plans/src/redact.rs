//! Portable plan presentation redaction under the selected grammar and engine plan vocabulary.

use culprit_model::i18n::{matches_catalog_phrase, matches_catalog_signed_ints};
use culprit_model::plan::{
    MAX_PLAN_BYTES, PlanConversionIssue, PlanExecutionMode, PlanIndexColumns, PlanNode, PlanParentRelationship,
    PortablePlan as Plan, is_hex_hash, is_iso_timestamp, is_server_version, is_valid_decoded_plan_ident,
    is_valid_subplan_name, plan_redaction_codes as codes, redact_json_prop_for_profile,
    redact_plan_expression_for_grammar, sanitize_plan_index_hint, sanitize_scanner_identifier_keep,
    sanitize_sql_type_name, strip_expression_db_qualifiers,
};
use culprit_model::{PlanPolicy, PlanProfile, Properties, catalog_key, dialect::GrammarProfile};

pub use culprit_model::plan::is_measurement;
use culprit_model::sql::{redact_expression_for_grammar, redact_sql_for_grammar};

#[derive(Clone, Copy)]
struct PlanRedaction {
    disclosure: culprit_model::disclosure::SqlDisclosure,
    grammar: &'static GrammarProfile,
    plan: &'static PlanProfile,
    preserve_subplan_references: bool,
    redact_parameter_type_schema: bool,
    ident_keep_parts: usize,
}

impl PlanRedaction {
    fn from_policy(policy: PlanPolicy) -> Self {
        Self {
            disclosure: culprit_model::disclosure::SqlDisclosure::redacted(policy),
            grammar: policy.grammar(),
            plan: policy.plan_profile(),
            preserve_subplan_references: policy.preserve_subplan_references(),
            redact_parameter_type_schema: policy.redact_parameter_type_schema(),
            ident_keep_parts: policy.plan_ident_keep_parts(),
        }
    }

    /// Index and trigger name strings admit at most one qualifier. Only owners with a
    /// separate schema component may retain that qualifier.
    fn schema_object(self, value: &str) -> Option<String> {
        self.disclosure.plan_schema_object(value)
    }
}

fn match_fact_catalog(plan: &'static PlanProfile, field: &str, value: &str) -> Option<String> {
    let keys = plan.plan_fact_catalog_keys.iter().find(|(k, _)| *k == field).map(|(_, keys)| *keys)?;
    keys.iter()
        .any(|&key| matches_catalog_phrase(key, value) || matches_catalog_signed_ints(key, value))
        .then(|| value.to_owned())
}

fn is_known_operator(op: &str, operators: &[&str]) -> bool {
    let trimmed = op.trim();
    if trimmed.is_empty() {
        return false;
    }
    let candidate = trimmed.strip_prefix("Parallel ").or_else(|| trimmed.strip_prefix("Async ")).unwrap_or(trimmed);
    operators.iter().any(|known| known.eq_ignore_ascii_case(candidate))
}

fn is_unsigned_int(s: &str) -> bool {
    !s.is_empty() && s.len() <= 20 && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_pruning_ratio(value: &str) -> bool {
    let Some((left, right)) = value.trim().split_once(" / ") else { return false };
    is_unsigned_int(left.trim()) && is_unsigned_int(right.trim())
}

fn is_dynamic_pruning_prop_key(key: &str, plan: &PlanProfile) -> bool {
    let mut parts = key.split(" · ");
    let (Some(idx), Some(kind), Some(unit), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    if !is_unsigned_int(idx) || !matches!(unit, "Parts" | "Granules") {
        return false;
    }
    plan.plan_json_enums
        .iter()
        .find(|(k, _)| *k == "Type")
        .is_some_and(|(_, allowed)| allowed.iter().any(|v| v.eq_ignore_ascii_case(kind)))
}

fn is_sample_sentence(value: &str) -> bool {
    [
        catalog_key!("core.plan.sample.digest"),
        catalog_key!("core.plan.sample.history"),
        catalog_key!("core.plan.sample.slow_log"),
    ]
    .into_iter()
    .any(|key| matches_catalog_phrase(key, value))
}

fn redact_prop_value(key: &str, value: &str, policy: PlanRedaction) -> Option<String> {
    if let Some((_, role)) = policy.plan.plan_prop_keys.iter().find(|(k, _)| *k == key) {
        return Some(match *role {
            role if culprit_model::plan::matches_plan_metric(role, value) => value.to_owned(),
            codes::PROP_IDENT => {
                sanitize_scanner_identifier_keep(value, policy.grammar, 4, policy.ident_keep_parts, true)
                    .unwrap_or_else(|| "…".into())
            }
            codes::PROP_TIMESTAMP => {
                if is_iso_timestamp(value) {
                    value.to_owned()
                } else {
                    "…".into()
                }
            }
            codes::PROP_EXPR => redact_plan_text(value, policy),
            codes::PROP_BOOL => {
                if matches!(value.trim(), "true" | "false" | "TRUE" | "FALSE" | "0" | "1") {
                    value.to_owned()
                } else {
                    "…".into()
                }
            }
            codes::PROP_PRUNING_RATIO => {
                if is_pruning_ratio(value) {
                    value.to_owned()
                } else {
                    "…".into()
                }
            }
            codes::PROP_SIGNED_INT => {
                if culprit_model::plan::is_signed_int(value) {
                    value.to_owned()
                } else {
                    "…".into()
                }
            }
            codes::PROP_HEX_HASH => {
                if is_hex_hash(value) {
                    value.to_owned()
                } else {
                    "…".into()
                }
            }
            codes::PROP_VERSION => {
                if is_server_version(value, policy.plan.fact_values("server_version_suffix")) {
                    value.to_owned()
                } else {
                    "…".into()
                }
            }
            codes::PROP_JSON => {
                if value.is_empty() {
                    String::new()
                } else {
                    redact_json_prop_for_profile(value, policy.plan, policy.grammar).unwrap_or_else(|| "…".into())
                }
            }
            _ => "…".into(),
        });
    }
    if let Some((_, allowed)) = policy.plan.plan_prop_enums.iter().find(|(k, _)| *k == key) {
        return Some(if allowed.iter().any(|candidate| candidate.eq_ignore_ascii_case(value.trim())) {
            value.to_owned()
        } else {
            "…".into()
        });
    }
    if key == "Sample" {
        return Some(if is_sample_sentence(value) { value.to_owned() } else { "…".into() });
    }
    if is_dynamic_pruning_prop_key(key, policy.plan) {
        return Some(if is_pruning_ratio(value) { value.to_owned() } else { "…".into() });
    }
    match_fact_catalog(policy.plan, key, value)
}

fn redact_props(props: &Properties, policy: PlanRedaction) -> Properties {
    props.iter().filter_map(|(k, v)| redact_prop_value(k, v, policy).map(|value| (k.clone(), value))).collect()
}

fn redact_plan_expression(text: &str, policy: PlanRedaction) -> String {
    redact_plan_expression_for_grammar(text, policy.grammar)
}

fn redact_plan_text(text: &str, policy: PlanRedaction) -> String {
    if text.len() > MAX_PLAN_BYTES {
        return "…".into();
    }
    let Some(stripped) = strip_expression_db_qualifiers(text, policy.grammar, policy.ident_keep_parts) else {
        return "…".into();
    };
    if policy.preserve_subplan_references {
        redact_plan_expression(&stripped, policy)
    } else {
        redact_expression_for_grammar(&stripped, policy.grammar)
    }
}

fn sanitize_index_columns(list: &[PlanIndexColumns], policy: PlanRedaction) -> Vec<PlanIndexColumns> {
    let grammar = policy.grammar;
    list.iter()
        .filter_map(|entry| {
            let name = policy.schema_object(&entry.name)?;
            let columns = entry
                .columns
                .iter()
                .filter_map(|c| sanitize_scanner_identifier_keep(c, grammar, 1, 1, false))
                .collect();
            let hash_columns = entry.hash_columns.as_ref().map(|cols| {
                cols.iter().filter_map(|c| sanitize_scanner_identifier_keep(c, grammar, 1, 1, false)).collect()
            });
            Some(PlanIndexColumns { name, columns, hash_columns })
        })
        .collect()
}

pub fn portable(input: crate::insights::PlanInput<'_>) -> Plan {
    redact_portable_plan(input.wire(), input.policy())
}

/// Redact a portable plan tree and its facts using the owner's declared policy and optional native type redactor.
pub fn redact_portable_plan(plan: &Plan, policy: PlanPolicy) -> Plan {
    redact_plan_for(plan, PlanRedaction::from_policy(policy))
}

fn redact_node_facts(n: &PlanNode, policy: PlanRedaction) -> culprit_model::plan::PlanNodeFacts {
    let mut f = n.facts.clone();
    f.scan_completion = f.scan_completion.take().filter(|scan| scan.is_valid());
    f.serial_execution_count =
        f.serial_execution_count.take().filter(|v| culprit_model::plan_facts::valid_serial_execution_count(v));
    f.selectivity_guess =
        f.selectivity_guess.as_deref().and_then(|v| match_fact_catalog(policy.plan, "selectivity_guess", v));
    f.partition_pruning =
        f.partition_pruning.as_deref().and_then(|v| match_fact_catalog(policy.plan, "partition_pruning", v));
    f.table_kind = f.table_kind.as_deref().and_then(|v| policy.plan.declared_fact("table_kind", v));
    f.index_method = f.index_method.as_deref().and_then(|v| policy.plan.declared_fact("index_method", v));
    f.join_filter = f.join_filter.as_deref().map(|v| redact_plan_text(v, policy));
    f.storage = f.storage.as_deref().and_then(|v| policy.plan.declared_fact("storage", v));
    f.join_buffer = f.join_buffer.as_deref().and_then(|v| policy.plan.declared_fact("join_buffer", v));
    f.join_buffer_join_type =
        f.join_buffer_join_type.as_deref().and_then(|v| policy.plan.declared_fact("join_buffer_join_type", v));
    f.table_alias =
        f.table_alias.as_deref().and_then(|v| sanitize_scanner_identifier_keep(v, policy.grammar, 1, 1, false));
    f.subplan_name = f.subplan_name.as_deref().filter(|v| is_valid_subplan_name(v, policy.grammar)).map(str::to_owned);
    f.aggregate_strategy =
        f.aggregate_strategy.as_deref().and_then(|v| policy.plan.declared_fact("aggregate_strategy", v));
    f.table_missing = f
        .table_missing
        .as_deref()
        .and_then(|v| sanitize_scanner_identifier_keep(v, policy.grammar, 4, policy.ident_keep_parts, true));
    f.conditions = f.conditions.iter().map(|v| redact_plan_text(v, policy)).collect();
    f.columns_without_statistics = f.columns_without_statistics.iter().map(|v| redact_plan_text(v, policy)).collect();
    f.used_key_parts = f.used_key_parts.iter().map(|v| redact_plan_text(v, policy)).collect();
    f.possible_index_names = f.possible_index_names.iter().filter_map(|v| policy.schema_object(v)).collect();
    f.possible_index_columns = f.possible_index_columns.as_deref().map(|list| sanitize_index_columns(list, policy));
    f.table_indexes = f.table_indexes.as_deref().map(|list| sanitize_index_columns(list, policy));
    if let Some(index) = &mut f.automatic_index {
        let before = index.columns.len();
        index.columns = index
            .columns
            .iter()
            .filter_map(|column| sanitize_scanner_identifier_keep(column, policy.grammar, 1, 1, false))
            .collect();
        if index.columns.len() != before {
            index.on_catalog_table = false;
        }
    }
    f.output_columns =
        f.output_columns.as_ref().map(|values| values.iter().map(|v| redact_plan_text(v, policy)).collect());
    f.user_functions = f
        .user_functions
        .iter()
        .filter_map(|v| sanitize_scanner_identifier_keep(v, policy.grammar, 4, policy.ident_keep_parts, false))
        .collect();
    for c in &mut f.conversions {
        c.expression = redact_plan_text(&c.expression, policy);
        if let PlanConversionIssue::Other(v) = &mut c.issue {
            *v = policy.plan.declared_fact("conversion_issue", v).unwrap_or_else(|| "…".into());
        }
    }
    if let Some(PlanParentRelationship::Other(v)) = &f.parent_relationship
        && policy.plan.declared_fact("parent_relationship", v).is_none()
    {
        f.parent_relationship = None;
    }
    for mode in [&mut f.actual_execution_mode, &mut f.estimated_execution_mode] {
        if let Some(PlanExecutionMode::Other(v)) = mode
            && policy.plan.declared_fact("execution_mode", v).is_none()
        {
            *mode = None;
        }
    }
    f
}

fn redact_node(n: &PlanNode, policy: PlanRedaction) -> PlanNode {
    let op = if is_known_operator(&n.op, policy.plan.plan_operators) { n.op.clone() } else { "…".into() };
    let mut projected = PlanNode {
        id: n.id,
        names: n.names.clone(),
        kind: n.kind,
        object: n.object.clone(),
        index: n.index.clone(),
        op,
        facts: redact_node_facts(n, policy),
        detail: n.detail.as_deref().map(|text| {
            culprit_model::plan::redact_operator_description(&n.op, text, policy.grammar, policy.plan)
                .unwrap_or_else(|| redact_plan_text(text, policy))
        }),
        seek_predicate: n.seek_predicate.as_deref().map(|p| redact_plan_text(p, policy)),
        predicate: n.predicate.as_deref().map(|p| redact_plan_text(p, policy)),
        props: redact_props(&n.props, policy),
        est_rows: n.est_rows,
        est_executions: n.est_executions,
        act_rows: n.act_rows,
        act_executions: n.act_executions,
        rows_read: n.rows_read,
        table_rows: n.table_rows,
        subtree_cost: n.subtree_cost,
        self_cost: n.self_cost,
        act_time_ms: n.act_time_ms,
        runtime: n.runtime.clone(),
        warnings: n.warnings.clone(),
        children: Vec::new(),
    };
    projected.redact_names(policy.grammar, policy.plan);
    if let Some(index) = &mut projected.facts.automatic_index
        && (projected.names.relation.is_none() || projected.names.relation != n.names.relation)
    {
        index.on_catalog_table = false;
    }
    projected
}

// Keep one output node per source node. Cloning the source subtree at every level
// would both recurse on the caller's stack and copy a deep tree quadratically.
fn redact_tree(root: &PlanNode, policy: PlanRedaction) -> PlanNode {
    let mut public = redact_node(root, policy);
    let mut pending = vec![(root, &mut public)];
    while let Some((source, output)) = pending.pop() {
        output.children = source.children.iter().map(|child| redact_node(child, policy)).collect();
        pending.extend(
            source.children.iter().zip(output.children.iter_mut()).filter(|(child, _)| !child.children.is_empty()),
        );
    }
    public
}

fn redact_plan_for(plan: &Plan, policy: PlanRedaction) -> Plan {
    let mut portable = Plan {
        engine: plan.engine.clone(),
        kind: plan.kind,
        total_cost: plan.total_cost,
        facts: plan.facts.clone(),
        index_hints: plan.index_hints.clone(),
        warnings: plan.warnings.clone(),
        view: None,
        statement: plan
            .statement
            .as_deref()
            .map(|s| if s.len() > MAX_PLAN_BYTES { "…".into() } else { redact_sql_for_grammar(s, policy.grammar) }),
        root: redact_tree(&plan.root, policy),
        props: redact_props(&plan.props, policy),
        raw: None,
        insights: None,
    };
    {
        let inspect = |plan: &Plan| policy.plan.query_work.statement_hints(plan);
        portable.facts.statement_hints = inspect(plan).filter(|hints| hints.maxdop_one || hints.forced_loop_join);
        // A collapsed or incomplete statement may have lost the context of a native hint.
        if portable.facts.statement_hints.is_some() && inspect(&portable) != portable.facts.statement_hints {
            portable.facts.statement_hints = None;
        }
        let f = &mut portable.facts;
        f.memory_grant_feedback = f.memory_grant_feedback.take().filter(|feedback| feedback.is_valid());
        f.flavor = f.flavor.as_deref().and_then(|v| policy.plan.declared_fact("flavor", v));
        f.server_version = f
            .server_version
            .as_deref()
            .filter(|v| is_server_version(v, policy.plan.fact_values("server_version_suffix")))
            .map(str::to_owned);
        f.memory_grant_warning =
            f.memory_grant_warning.as_deref().and_then(|v| policy.plan.declared_fact("memory_grant_warning", v));
        f.compiled_parameters = f.compiled_parameters.as_deref().map(|v| redact_plan_text(v, policy));
        if let Some(context) = &mut f.parameter_context {
            redact_parameter_context_for(context, policy);
        }
        for c in &mut f.conversions {
            c.expression = redact_plan_text(&c.expression, policy);
            if let PlanConversionIssue::Other(v) = &mut c.issue {
                *v = policy.plan.declared_fact("conversion_issue", v).unwrap_or_else(|| "…".into());
            }
        }
        f.changed_columns.retain_mut(|col| {
            // A masked database cannot establish ownership in a different catalog.
            if col.catalog.is_some()
                || !is_valid_decoded_plan_ident(col.table.as_str())
                || !is_valid_decoded_plan_ident(col.column.as_str())
            {
                return false;
            }
            col.schema = if policy.plan.plan_ident_keep_parts >= 2 {
                col.schema.as_ref().filter(|s| is_valid_decoded_plan_ident(s.as_str())).cloned()
            } else {
                None
            };
            col.data_type = sanitize_sql_type_name(&col.data_type, policy.grammar, policy.redact_parameter_type_schema)
                .unwrap_or_else(|| "…".into());
            true
        });
        f.generic_plan_reason =
            f.generic_plan_reason.as_deref().and_then(|v| match_fact_catalog(policy.plan, "generic_plan_reason", v));
        f.cost_basis = f.cost_basis.as_deref().and_then(|v| match_fact_catalog(policy.plan, "cost_basis", v));
        f.parallelism_blocker =
            f.parallelism_blocker.as_deref().and_then(|v| policy.plan.declared_fact("parallelism_blocker", v));
        f.optimization_early_abort = f
            .optimization_early_abort
            .as_deref()
            .and_then(|v| policy.plan.declared_fact("optimization_early_abort", v));
        f.statistics_maintenance =
            f.statistics_maintenance.as_deref().and_then(|v| policy.plan.declared_fact("statistics_maintenance", v));
        f.query_hash = f.query_hash.as_deref().filter(|v| is_hex_hash(v)).map(str::to_owned);
        f.query_identifier = f
            .query_identifier
            .as_deref()
            .filter(|v| culprit_model::plan::is_signed_int(v) || is_hex_hash(v))
            .map(str::to_owned);
        f.virtual_indexes = f.virtual_indexes.iter().filter_map(|v| policy.schema_object(v)).collect();
        for trigger in &mut f.trigger_timings {
            trigger.name = policy.schema_object(&trigger.name).unwrap_or_else(|| "…".into());
            trigger.relation = trigger
                .relation
                .as_deref()
                .and_then(|r| sanitize_scanner_identifier_keep(r, policy.grammar, 3, policy.ident_keep_parts, false));
        }
    }
    for hint in &mut portable.index_hints {
        sanitize_plan_index_hint(hint, policy.plan);
    }
    portable.render_recorded_messages();
    portable
}

pub fn redact_parameter_context(context: &mut culprit_model::plan_facts::PlanParameterContext, policy: PlanPolicy) {
    redact_parameter_context_for(context, PlanRedaction::from_policy(policy));
}

fn redact_parameter_context_for(context: &mut culprit_model::plan_facts::PlanParameterContext, policy: PlanRedaction) {
    culprit_model::plan::facts::redact_parameter_context(context, policy.grammar, |data_type| {
        match policy.plan.redact_parameter_type {
            Some(redact_type) => redact_type(data_type),
            None => sanitize_sql_type_name(data_type, policy.grammar, false),
        }
    });
}

fn start_of_plan(raw: &str) -> &str {
    raw.trim_start_matches('\u{feff}').trim_start()
}

/// Redact original plan text from a checked view. Use the same owner that admitted the raw plan.
pub fn redact_native_in(raw: &str, policy: PlanPolicy) -> String {
    redact_native_for_profile(raw, policy.plan_profile(), policy.grammar())
}

/// Redact original native plan text using a policy from the same checked view.
pub fn plan_in(raw: &str, policy: PlanPolicy) -> culprit_model::plan::DefinitionPayload {
    redact_native_definition(raw, policy.plan_profile(), policy.grammar())
}

/// Redact original native plan text using an engine's plan and grammar profiles.
pub fn plan_for_profile(
    raw: &str,
    plan: &PlanProfile,
    grammar: &GrammarProfile,
) -> culprit_model::plan::DefinitionPayload {
    redact_native_definition(raw, plan, grammar)
}

/// Enforce the owner's native definition contract after redaction. An XML fragment
/// can be safe to display while still failing admission as a complete plan.
pub fn redact_native_definition(
    raw: &str,
    plan: &PlanProfile,
    grammar: &GrammarProfile,
) -> culprit_model::plan::DefinitionPayload {
    use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
    match plan.xml_plan_redaction {
        Some(xml) => xml.definition(raw, grammar),
        None if start_of_plan(raw).starts_with('<') => {
            DefinitionPayload::Unavailable { reason: PayloadUnavailable::RedactionFailed }
        }
        None => DefinitionPayload::from_redacted_text(redact_native_for_profile(raw, plan, grammar)),
    }
}

/// XML is handled only by its native owner, including partial documents with a
/// non-XML prefix. JSON and text use the same owner's portable vocabulary.
fn redact_native_for_profile(raw: &str, plan: &PlanProfile, grammar: &GrammarProfile) -> String {
    let trimmed = start_of_plan(raw);
    if let Some(xml) = plan.xml_plan_redaction {
        if trimmed.starts_with('<') || (xml.contains_markup)(raw) {
            return (xml.redact)(raw, grammar);
        }
    } else if trimmed.starts_with('<') {
        return culprit_model::XmlPlanRedaction::WITHHELD.to_owned();
    }
    if trimmed.starts_with(['{', '[']) {
        return culprit_model::plan::redact_json_plan_for_profile(raw, plan, grammar).unwrap_or_else(|| "…".into());
    }
    culprit_model::plan::redact_text_plan_for_profile(raw, plan, grammar)
}

#[cfg(test)]
pub(crate) fn test_double_quote_grammar() -> &'static culprit_model::GrammarProfile {
    &tests::TEST_GRAMMAR
}

#[cfg(test)]
pub(crate) fn test_plan_policy() -> PlanPolicy {
    tests::test_policy()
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
        fn quote(&self, ident: &str) -> Result<String, culprit_model::dialect::EmptyIdentifier> {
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

    pub(super) static TEST_GRAMMAR: GrammarProfile = GrammarProfile {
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
        redact_template_leads: &["SELECT", "WITH", "INSERT", "UPDATE", "DELETE", "MERGE", "REPLACE", "VALUES", "TABLE"],
        redact_ddl_modifiers: &["UNIQUE"],
        redact_parameter_header: false,
        redact_explain_forms: &[&[]],
        redact_explain_paren_options: &[],
        redact_known_non_template_leads: &[&["EXPLAIN"], &["SET"]],
        redact_batch_terminator: None,
        redact_implicit_boundary_words: &[],
        redact_implicit_boundary_exceptions: &[],
        redact_cut_clauses: &[],
        redact_external_relation_functions: &[],
        redact_parameter_markers: &["?", "$N", "@name"],
        redact_pattern_operators: &["LIKE", "ILIKE"],
        two_part_relation_leads_with_database: false,
        redact_two_part_builtin_qualifiers: &[],
        compilation_recheck_directive: None,
    };

    const TEST_PLAN_PROFILE: PlanProfile = PlanProfile {
        system_relation: |_, _, _| false,
        catalog_numbers: PlanCatalogNumbers { logical_table_row_estimates: false, parallel_settings: None },
        plan_work_threshold: |_| None,
        infer_unqualified_catalog_objects: false,
        date_cast_index_use: DateCastIndexUse::TreatAsWrapped,
        parallel_worker_rows: None,
        plan_export_flavor_labels: &[],
        coverage_wording: PlanCoverageWording { generic_override: None, regular: None },
        leading_wildcard_advice: None,
        non_sargable_advice: |_| culprit_model::i18n::Message::from(""),
        statistics_advice: None,
        spill_advice: None,
        query_work: &PlanQueryWork::NONE,
        unsupported_format: None,
        deadlock_retry_detail: None,
        deadlock_limitation: None,
        keeps_deadlock_collection_sentence: |_| false,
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
        redact_parameter_type: Some(|_| Some("[app].[TenantType]".into())),
        xml_plan_redaction: None,
        plan_operators: &["Index Scan", "Seq Scan", "Filter", "Nested Loop", "Sort"],
        plan_text_labels: &["Filter", "Index Cond"],
        plan_text_measures: &[],
        plan_trailing_metric_keys: &["cost", "rows", "width", "time", "loops"],
        plan_json_keys: &[],
        plan_json_enums: &[],
        plan_prop_keys: &[
            ("Rows", culprit_model::plan::plan_redaction_codes::METRIC_UINT),
            ("Filter", culprit_model::plan::plan_redaction_codes::PROP_EXPR),
        ],
        plan_prop_enums: &[],
        plan_fact_enums: &[],
        plan_fact_catalog_keys: &[],
        plan_ident_keep_parts: 2,
        plan_text_syntax: culprit_model::plan::plan_redaction_codes::TEXT_SYNTAX_COSTED_TREE,
        plan_sensitive_operators: &[],
        plan_synthetic_targets: &[],
        plan_table_operators: &[],
        plan_safe_descriptions: &[],
        plan_object_labels: &[],
    };

    pub(super) fn test_policy() -> PlanPolicy {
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
            monitoring: culprit_model::MonitoringProfile::EMPTY,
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

        let redacted = redact_portable_plan(&plan, test_policy());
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
    fn native_plans_use_only_the_selected_owners_xml_handler_and_plan_vocabulary() {
        static XML_PROFILE: PlanProfile = PlanProfile {
            xml_plan_redaction: Some(&culprit_model::XmlPlanRedaction {
                contains_markup: |raw| raw.contains("<Plan>"),
                redact: |raw, grammar| {
                    assert!(raw.contains("<Plan>"), "unexpected XML dispatch for {raw:?}");
                    assert!(std::ptr::eq(grammar, &TEST_GRAMMAR));
                    "<Plan redacted='true'/>".into()
                },
                is_document: |raw| raw == "<Plan redacted='true'/>",
            }),
            plan_json_keys: &[("Filter", codes::JSON_EXPR), ("Rows", codes::METRIC_UINT)],
            ..TEST_PLAN_PROFILE
        };
        let policy = PlanPolicy { plan: &XML_PROFILE, ..test_policy() };
        let raw = "<Plan><Stmt val='secret'/></Plan>";
        assert_eq!(redact_native_in(raw, policy), "<Plan redacted='true'/>");
        assert_eq!(redact_native_in(&format!("prefix {raw}"), policy), "<Plan redacted='true'/>");
        assert_eq!(redact_native_in(raw, test_policy()), culprit_model::XmlPlanRedaction::WITHHELD);

        let json = redact_native_in(r#"{"Filter":"code = 'SECRET-JSON'","Rows":10}"#, policy);
        assert!(!json.contains("SECRET-JSON"));
        assert_eq!(serde_json::from_str::<serde_json::Value>(&json).unwrap()["Rows"], 10);

        let text = redact_native_in("Seq Scan on orders (filter: email = 'SECRET-TEXT')", policy);
        assert!(!text.contains("SECRET-TEXT"));
        assert_eq!(redact_native_in("Filter: (email = 'SECRET-TEXT')", policy), "Filter: (email = '?')");
    }

    #[test]
    fn sql_type_metadata_requires_a_single_identifier_or_declared_modifiers() {
        for data_type in [
            "numeric(10, 2)",
            "nvarchar(MAX)",
            "timestamp(3) with time zone",
            "DOUBLE PRECISION",
            "character varying(32)",
            "INT UNSIGNED",
            "integer[]",
        ] {
            assert_eq!(sanitize_sql_type_name(data_type, &TEST_GRAMMAR, false).as_deref(), Some(data_type));
        }
        let qualified = "private_database.schema.InvoiceType";
        assert_eq!(sanitize_sql_type_name(qualified, &TEST_GRAMMAR, false).as_deref(), Some("schema.InvoiceType"));
        assert_eq!(sanitize_sql_type_name(qualified, &TEST_GRAMMAR, true).as_deref(), Some("InvoiceType"));
        for malformed in [
            "varchar(10) secret_tenant",
            "int(host)",
            "nvarchar(host)",
            "decimal(10,2) secret",
            "timestamp with secret zone",
            "public..foo",
            "a.b.c.d.e",
            "secret foo",
            "private(20)",
        ] {
            assert_eq!(sanitize_sql_type_name(malformed, &TEST_GRAMMAR, false), None, "{malformed}");
        }
    }

    #[test]
    fn portable_numeric_facts_require_canonical_counts_and_identifiers() {
        let mut plan = bare_plan();
        plan.root.facts.serial_execution_count = Some(u64::MAX.to_string());
        plan.facts.query_identifier = Some("-17".into());
        let published = redact_portable_plan(&plan, test_policy());
        assert_eq!(published.root.facts.serial_execution_count, plan.root.facts.serial_execution_count);
        assert_eq!(published.facts.query_identifier, plan.facts.query_identifier);
        for (count, id) in [("0000", " +123 "), ("01", "01"), ("0", "+1"), ("18446744073709551616", "-0")] {
            plan.root.facts.serial_execution_count = Some(count.into());
            plan.facts.query_identifier = Some(id.into());
            let published = redact_portable_plan(&plan, test_policy());
            assert_eq!(published.root.facts.serial_execution_count, None);
            assert_eq!(published.facts.query_identifier, None);
        }
    }

    #[test]
    fn ambiguous_json_is_never_reinterpreted_as_a_text_plan() {
        let over_depth = format!("{}{}", "[".repeat(129), "]".repeat(129));
        for raw in [
            r#"{"Plan":{"Filter":"sensitive","F\u0069lter":"other"}}"#,
            "{\nFilter: (sensitive = 42)",
            "{\"Rows\": 3}\nFilter: (sensitive = 42)",
            &over_depth,
        ] {
            assert_eq!(redact_native_in(raw, test_policy()), "…");
            assert_eq!(redact_native_for_profile(raw, &TEST_PLAN_PROFILE, &TEST_GRAMMAR), "…");
        }
        let admitted = format!("{}{}", "[".repeat(127), "]".repeat(127));
        assert!(culprit_model::plan::redact_json_plan_for_policy(&admitted, &test_policy()).is_some());
    }

    fn bare_plan() -> PortablePlan {
        let root = PlanNode {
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
        PortablePlan {
            engine: TEST_ENGINE.clone(),
            kind: PlanKind::Estimated,
            statement: None,
            total_cost: 1.0,
            root,
            warnings: vec![],
            index_hints: vec![],
            props: Properties::new(),
            facts: PlanFacts::default(),
            raw: None,
            insights: None,
            view: None,
        }
    }

    #[test]
    fn in_memory_plan_counters_require_the_same_evidence_as_decoded_values() {
        use culprit_model::plan_facts::{
            PlanMemoryGrantFeedback, PlanMemoryGrantFeedbackState, PlanScanCompletion, PlanScanThread,
        };
        let mut plan = bare_plan();
        plan.facts.memory_grant_feedback = Some(PlanMemoryGrantFeedback {
            state: PlanMemoryGrantFeedbackState::Adjusting,
            previous_grant_kb: Some("8192".into()),
            runtime_observed: true,
            issues: vec![],
        });
        plan.root.facts.scan_completion = Some(PlanScanCompletion {
            parallel: Some(false),
            threads: vec![PlanScanThread {
                thread: 0,
                executions: Some("1".into()),
                end_of_scans: Some("1".into()),
                rebinds: None,
                rewinds: None,
            }],
        });
        let public = redact_portable_plan(&plan, test_policy());
        assert_eq!(public.facts.memory_grant_feedback, plan.facts.memory_grant_feedback);
        assert_eq!(public.root.facts.scan_completion, plan.root.facts.scan_completion);
        plan.facts.memory_grant_feedback.as_mut().unwrap().previous_grant_kb = Some("private grant".into());
        plan.root.facts.scan_completion.as_mut().unwrap().threads[0].executions = Some("private scan".into());
        let withheld = redact_portable_plan(&plan, test_policy());
        assert!(withheld.facts.memory_grant_feedback.is_none());
        assert!(withheld.root.facts.scan_completion.is_none());
        assert!(!serde_json::to_string(&withheld).unwrap().contains("private"));
    }

    #[test]
    fn deep_projection_keeps_sibling_order_and_redacts_every_node() {
        let mut plan = bare_plan();
        plan.root.detail = Some("price = 'private'".into());
        let leaf = plan.root.clone();
        let depth = u32::from(culprit_model::engine_owners::MAX_OWNER_DEPTH) - 1;
        for i in 1..depth {
            plan.root = PlanNode {
                id: i,
                children: vec![plan.root, PlanNode { id: i + depth, ..leaf.clone() }],
                ..leaf.clone()
            };
        }
        let public = redact_portable_plan(&plan, test_policy());
        assert_eq!(public.depth(), depth as usize);
        let mut node = &public.root;
        for i in (1..depth).rev() {
            assert_eq!(node.id, i);
            assert_eq!(node.children[1].id, i + depth);
            node = &node.children[0];
        }
        assert_eq!(node.id, 0);
        assert!(public.nodes().iter().all(|n| n.detail.as_deref() == Some("price = '?'")));
    }

    #[test]
    fn props_require_declared_metric_key_and_redact_by_key_role() {
        let mut plan = bare_plan();
        plan.root.props.insert("Filter".into(), "987654321".into());
        plan.root.props.insert("Rows".into(), "1200".into());
        plan.root.props.insert("UnknownMetric".into(), "8kB".into());
        plan.root.props.insert("SecretNumber".into(), "987654321".into());
        plan.props.insert("Filter".into(), "987654321".into());
        plan.props.insert("Rows".into(), "SELECT 'CANARY_BAD_METRIC'".into());
        plan.props.insert("UnknownPlanMetric".into(), "4MB".into());
        let redacted = redact_portable_plan(&plan, test_policy());
        assert_eq!(redacted.root.props.get("Filter").map(String::as_str), Some("?"));
        assert_eq!(redacted.root.props.get("Rows").map(String::as_str), Some("1200"));
        assert_eq!(redacted.root.props.get("UnknownMetric"), None);
        assert_eq!(redacted.root.props.get("SecretNumber"), None);
        assert_eq!(redacted.props.get("Filter").map(String::as_str), Some("?"));
        assert_eq!(redacted.props.get("Rows").map(String::as_str), Some("…"));
        assert_eq!(redacted.props.get("UnknownPlanMetric"), None);
    }

    #[test]
    fn redact_plan_expression_uses_scanner_and_bounds_subplan_number() {
        let policy = PlanRedaction::from_policy(test_policy());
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
                    schema: Some(SqlIdent::new("CANARY_SCHEMA\u{202E}'").unwrap()),
                    relation: SqlIdent::new("orders WHERE x = '\u{200B}CANARY_REL'").unwrap(),
                }),
                index: Some(SqlIdent::new("ix; \u{202E}CANARY_NAMES_IDX").unwrap()),
                alias: Some(SqlIdent::new("a; \u{200B}CANARY_NAMES_ALIAS").unwrap()),
                partition_parent: Some(PlanRelationName {
                    catalog: Some(SqlIdent::new("CANARY_PARENT_CAT").unwrap()),
                    schema: None,
                    relation: SqlIdent::new("parent WHERE s = '\u{202E}CANARY_PARENT'").unwrap(),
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
                    on_catalog_table: true,
                    columns: vec!["bad; CANARY_AUTO_COL".into(), "bad; CANARY_AUTO_TBL".into()],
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
                    relation: SqlIdent::new("bad; \u{202E}CANARY_HINT_REL").unwrap(),
                }),
                equality: vec![
                    SqlIdent::new("good_eq").unwrap(),
                    SqlIdent::new("bad; \u{200B}CANARY_HINT_EQ").unwrap(),
                ],
                inequality: vec![SqlIdent::new("bad; \u{202E}CANARY_HINT_INEQ").unwrap()],
                include: vec![SqlIdent::new("bad; \u{200B}CANARY_HINT_INC").unwrap()],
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
                    catalog: None,
                    schema: Some(SqlIdent::new("bad; \u{202E}CANARY_CHG_SCH").unwrap()),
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

        let redacted = redact_portable_plan(&plan, test_policy());
        let wire = serde_json::to_string(&redacted).unwrap();
        assert!(!wire.contains("CANARY_"), "plan tree redaction leaked canary: {wire}");
        assert_eq!(redacted.root.op, "…");
        assert_eq!(redacted.root.object, None);
        assert_eq!(redacted.root.index, None);
        assert_eq!(redacted.facts.virtual_indexes, vec!["good_hypo"]);
        assert_eq!(redacted.root.facts.possible_index_names, vec!["valid_ix"]);
        assert_eq!(redacted.index_hints[0].equality, vec![SqlIdent::new("good_eq").unwrap()]);
        let again = redact_portable_plan(&redacted, test_policy());
        assert_eq!(serde_json::to_string(&again).unwrap(), wire);
    }

    #[derive(Clone, Copy, Debug)]
    enum RenderFormat {
        Plain,
        Markdown,
        Html,
    }

    /// One helper for every text rendering of a plan:
    /// 1. Positively assert every name in `required_present` appears in its strictly quoted and
    ///    format-escaped form (so a rendering that drops a name cannot pass vacuously).
    /// 2. Strip every valid quoted (and format-escaped) form of `hostile_names`, then assert no
    ///    raw (or unquoted format-escaped) hostile name remains.
    fn assert_never_unquoted(
        rendered: &str,
        grammar: &culprit_model::GrammarProfile,
        hostile_names: &[&str],
        required_present: &[&str],
        format: RenderFormat,
        context: &str,
    ) {
        for &req in required_present {
            let q = grammar.quote_strict(req).unwrap();
            let present = match format {
                RenderFormat::Plain => rendered.contains(&q),
                RenderFormat::Markdown => {
                    rendered.contains(&crate::export::markdown::text(&q))
                        || rendered.contains(&crate::export::markdown::code(&q))
                        || hostile_names.iter().any(|&other| {
                            let qo = grammar.quote_strict(other).unwrap();
                            rendered.contains(&crate::export::markdown::code(&format!("{q}.{qo}")))
                                || rendered.contains(&crate::export::markdown::code(&format!("{qo}.{q}")))
                        })
                }
                RenderFormat::Html => rendered.contains(&crate::export::svg::escape(&q)),
            };
            assert!(
                present,
                "{context}: required hostile name {req:?} missing in quoted+escaped form ({q:?}):\n{rendered}"
            );
        }

        let mut quoted_forms: Vec<String> = Vec::new();
        for &name in hostile_names {
            let q = grammar.quote_strict(name).unwrap();
            match format {
                RenderFormat::Plain => quoted_forms.push(q),
                RenderFormat::Markdown => {
                    quoted_forms.push(crate::export::markdown::text(&q));
                    quoted_forms.push(crate::export::markdown::code(&q));
                }
                RenderFormat::Html => quoted_forms.push(crate::export::svg::escape(&q)),
            }
        }
        if matches!(format, RenderFormat::Markdown) {
            for &a in hostile_names {
                let qa = grammar.quote_strict(a).unwrap();
                for &b in hostile_names {
                    let qb = grammar.quote_strict(b).unwrap();
                    quoted_forms.push(crate::export::markdown::code(&format!("{qa}.{qb}")));
                }
            }
        }
        quoted_forms.sort_by_key(|s| std::cmp::Reverse(s.len()));
        quoted_forms.dedup();

        let mut stripped = rendered.to_owned();
        for form in &quoted_forms {
            stripped = stripped.replace(form, "");
        }
        for &name in hostile_names {
            assert!(
                !stripped.contains(name),
                "{context}: raw hostile name {name:?} appeared unquoted or unescaped in:\n{rendered}"
            );
            match format {
                RenderFormat::Markdown => {
                    let esc = crate::export::markdown::text(name);
                    assert!(
                        !stripped.contains(&esc),
                        "{context}: Markdown-escaped hostile name {name:?} appeared unquoted in:\n{rendered}"
                    );
                }
                RenderFormat::Html => {
                    let esc = crate::export::svg::escape(name);
                    assert!(
                        !stripped.contains(&esc),
                        "{context}: HTML-escaped hostile name {name:?} appeared unquoted in:\n{rendered}"
                    );
                }
                RenderFormat::Plain => {}
            }
        }
    }

    fn strip_balanced_markdown_code_spans(md: &str) -> std::result::Result<String, String> {
        let bytes = md.as_bytes();
        let mut out = String::with_capacity(md.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'\\' && bytes.get(i + 1) == Some(&b'`') {
                out.push_str("\\`");
                i += 2;
                continue;
            }
            if bytes[i] == b'`' {
                let mut ticks = 0;
                while bytes.get(i + ticks) == Some(&b'`') {
                    ticks += 1;
                }
                let mut j = i + ticks;
                let mut closed = None;
                while j < bytes.len() {
                    if bytes[j] == b'\n' && bytes.get(j + 1) == Some(&b'\n') {
                        break;
                    }
                    if bytes[j] == b'`' {
                        let mut run = 0;
                        while bytes.get(j + run) == Some(&b'`') {
                            run += 1;
                        }
                        if run == ticks {
                            closed = Some(j + run);
                            break;
                        }
                        j += run;
                        continue;
                    }
                    j += 1;
                }
                let Some(end) = closed else {
                    return Err(format!("unclosed {ticks}-backtick code span at byte {i} in:\n{md}"));
                };
                i = end;
                continue;
            }
            let ch = md[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
        Ok(out)
    }

    fn count_unescaped_pipes(line: &str) -> usize {
        let bytes = line.as_bytes();
        let mut count = 0;
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if bytes[i] == b'|' {
                count += 1;
            }
            i += 1;
        }
        count
    }

    fn assert_markdown_escaping_intact(md: &str, context: &str) {
        let outside = strip_balanced_markdown_code_spans(md)
            .unwrap_or_else(|err| panic!("{context}: broken Markdown code span: {err}"));
        assert!(!outside.contains("<img"), "{context}: unescaped HTML tag leaked in Markdown:\n{md}");
        assert!(
            !outside.replace("\\](", "").contains("]("),
            "{context}: unescaped Markdown link syntax `](` leaked:\n{md}"
        );
        assert!(
            !outside.replace("\\`", "").contains('`'),
            "{context}: unescaped backtick leaked outside code span:\n{md}"
        );
        for (idx, _) in outside.match_indices('&') {
            let tail = &outside[idx..];
            assert!(
                tail.starts_with("&lt;")
                    || tail.starts_with("&gt;")
                    || tail.starts_with("&amp;")
                    || tail.starts_with("&quot;")
                    || tail.starts_with("&#"),
                "{context}: unescaped `&` leaked in Markdown at {tail:?}:\n{md}"
            );
        }
        let mut expected_pipes: Option<usize> = None;
        for line in md.lines() {
            if line.starts_with('|') && line.ends_with('|') {
                let pipes = count_unescaped_pipes(line);
                match expected_pipes {
                    None => expected_pipes = Some(pipes),
                    Some(exp) => assert_eq!(
                        pipes, exp,
                        "{context}: unescaped pipe broke Markdown table row ({pipes} vs {exp}): {line}\n{md}"
                    ),
                }
            } else {
                expected_pipes = None;
            }
        }
    }

    fn assert_html_and_svg_escaping_intact(html: &str, context: &str) {
        assert!(!html.contains("<img"), "{context}: raw `<img` tag leaked in HTML/SVG:\n{html}");
        assert!(!html.contains("&`"), "{context}: raw unescaped `&` leaked in HTML/SVG:\n{html}");
        // Verify SVG `<text class="obj">...</text>` never slices a quoted label mid-quote (R47a-L1).
        let mut cursor = html;
        while let Some(at) = cursor.find(r#"<text class="obj""#) {
            let rest = &cursor[at..];
            let Some(gt) = rest.find('>') else { break };
            let after_gt = &rest[gt + 1..];
            let Some(end) = after_gt.find("</text>") else { break };
            let content = &after_gt[..end];
            if content.starts_with("&quot;") || content.starts_with('`') || content.starts_with('[') {
                assert!(
                    !content.ends_with('…'),
                    "{context}: SVG truncated a quoted Class-1 label inside its quotes: {content:?}"
                );
            }
            cursor = &after_gt[end + "</text>".len()..];
        }
    }

    #[test]
    fn class1_typed_hostile_names_survive_single_component_and_render_strictly_quoted() {
        use culprit_model::plan::{ExportNote, ExportOptions, PlanChangedColumn, PlanIndexHint, PlanWarning};

        let schema_raw = "CANARY_SCHEMA'";
        let rel_raw = "orders WHERE x = 'CANARY_REL'";
        let idx_raw = "ix; CANARY_NAMES_IDX";
        let alias_raw = "a; CANARY_NAMES_ALIAS";
        let parent_raw = "parent WHERE s = 'CANARY_PARENT'";
        let hint_rel_raw = "bad; CANARY_HINT_REL";
        let hint_eq_raw = "bad; CANARY_HINT_EQ";
        let hint_ineq_raw = "bad; CANARY_HINT_INEQ";
        let hint_inc_raw = "bad; CANARY_HINT_INC";
        let chg_sch_raw = "bad; CANARY_CHG_SCH";
        let fmt_hostile = r#"bad|<img&`x](y"#;

        let make_scan_node = |id: u32,
                              kind: NodeKind,
                              op: &str,
                              schema: &str,
                              rel: &str,
                              idx: &str,
                              predicate: Option<&str>,
                              est_rows: f64,
                              act_rows: Option<f64>,
                              rows_read: Option<f64>| PlanNode {
            id,
            names: PlanNodeNames {
                relation: Some(PlanRelationName {
                    catalog: Some(SqlIdent::new("CANARY_CATALOG").unwrap()),
                    schema: Some(SqlIdent::new(schema).unwrap()),
                    relation: SqlIdent::new(rel).unwrap(),
                }),
                index: Some(SqlIdent::new(idx).unwrap()),
                alias: Some(SqlIdent::new(alias_raw).unwrap()),
                partition_parent: Some(PlanRelationName {
                    catalog: Some(SqlIdent::new("CANARY_PARENT_CAT").unwrap()),
                    schema: None,
                    relation: SqlIdent::new(parent_raw).unwrap(),
                }),
            },
            op: op.into(),
            kind,
            detail: None,
            object: Some(rel.into()),
            index: Some(idx.into()),
            seek_predicate: (kind == NodeKind::Seek).then(|| "status = '?'".into()),
            predicate: predicate.map(str::to_owned),
            est_rows,
            est_executions: 1.0,
            act_rows,
            act_executions: Some(1.0),
            rows_read,
            table_rows: Some(50_000.0),
            subtree_cost: 50.0,
            self_cost: 50.0,
            act_time_ms: Some(200.0),
            runtime: None,
            warnings: vec![PlanWarning::MissingStatistics],
            props: Properties::new(),
            facts: PlanNodeFacts { columns_without_statistics: vec!["status".into()], ..Default::default() },
            children: vec![],
        };

        let build_plan = |rel: &str, idx: &str, schema: &str| {
            let child_scan = make_scan_node(
                1,
                NodeKind::Scan,
                "Seq Scan",
                schema,
                rel,
                idx,
                Some("status = '?'"),
                10.0,
                Some(500.0),
                Some(50_000.0),
            );
            let child_func = make_scan_node(
                2,
                NodeKind::Scan,
                "Seq Scan",
                schema,
                rel,
                idx,
                Some("lower(status) = '?'"),
                10.0,
                Some(500.0),
                Some(50_000.0),
            );
            let mut root = make_scan_node(
                0,
                NodeKind::Seek,
                "Index Scan",
                schema,
                rel,
                idx,
                None,
                10.0,
                Some(500.0),
                Some(50_000.0),
            );
            root.children = vec![child_scan, child_func];
            PortablePlan {
                engine: TEST_ENGINE.clone(),
                kind: PlanKind::Actual,
                statement: None,
                total_cost: 200.0,
                root,
                warnings: vec![],
                index_hints: vec![PlanIndexHint {
                    target: Some(PlanRelationName {
                        catalog: Some(SqlIdent::new("CANARY_HINT_CAT").unwrap()),
                        schema: Some(SqlIdent::new(schema).unwrap()),
                        relation: SqlIdent::new(hint_rel_raw).unwrap(),
                    }),
                    equality: vec![SqlIdent::new("good_eq").unwrap(), SqlIdent::new(hint_eq_raw).unwrap()],
                    inequality: vec![SqlIdent::new(hint_ineq_raw).unwrap()],
                    include: vec![SqlIdent::new(hint_inc_raw).unwrap()],
                    impact_pct: 50.0,
                }],
                props: Properties::new(),
                facts: PlanFacts {
                    changed_columns: vec![PlanChangedColumn {
                        catalog: None,
                        schema: Some(SqlIdent::new(chg_sch_raw).unwrap()),
                        table: SqlIdent::new("orders").unwrap(),
                        column: SqlIdent::new("email").unwrap(),
                        data_type: "varchar(200)".into(),
                    }],
                    ..Default::default()
                },
                raw: None,
                insights: None,
                view: None,
            }
        };

        let policy = test_policy();
        let grammar = policy.grammar();
        let all_ten: &[&str] = &[
            schema_raw,
            rel_raw,
            idx_raw,
            alias_raw,
            parent_raw,
            hint_rel_raw,
            hint_eq_raw,
            hint_ineq_raw,
            hint_inc_raw,
            chg_sch_raw,
            fmt_hostile,
        ];

        for (case_label, rel, idx, schema) in
            [("original-10", rel_raw, idx_raw, schema_raw), ("format-breaking", fmt_hostile, fmt_hostile, fmt_hostile)]
        {
            let plan = build_plan(rel, idx, schema);
            let redacted = redact_portable_plan(&plan, policy);
            assert_eq!(redacted.root.object, None);
            assert_eq!(redacted.root.index, None);
            let r_rel = redacted.root.names.relation.as_ref().unwrap();
            assert_eq!(r_rel.catalog, None);
            assert_eq!(r_rel.schema.as_ref().map(SqlIdent::as_str), Some(schema));
            assert_eq!(r_rel.relation.as_str(), rel);
            assert_eq!(redacted.root.names.index.as_ref().map(SqlIdent::as_str), Some(idx));
            assert_eq!(redacted.root.names.alias.as_ref().map(SqlIdent::as_str), Some(alias_raw));
            assert_eq!(redacted.root.names.partition_parent.as_ref().unwrap().catalog, None);
            assert_eq!(redacted.root.names.partition_parent.as_ref().unwrap().relation.as_str(), parent_raw);
            assert_eq!(redacted.index_hints[0].target.as_ref().unwrap().catalog, None);
            assert_eq!(redacted.index_hints[0].target.as_ref().unwrap().relation.as_str(), hint_rel_raw);
            assert_eq!(redacted.index_hints[0].equality.len(), 2);
            assert_eq!(redacted.index_hints[0].inequality[0].as_str(), hint_ineq_raw);
            assert_eq!(redacted.index_hints[0].include[0].as_str(), hint_inc_raw);
            assert_eq!(redacted.facts.changed_columns[0].schema.as_ref().map(SqlIdent::as_str), Some(chg_sch_raw));

            let input = crate::insights::PlanInput::for_policy(&redacted, policy).unwrap();
            let notes = vec![ExportNote {
                title: "Step note".into(),
                detail: Some("Step detail".into()),
                fix: Some("Step fix".into()),
                node: Some(0),
            }];
            let opts = ExportOptions { redact: true, notes };

            let q_rel = grammar.quote_strict(rel).unwrap();
            let q_idx = grammar.quote_strict(idx).unwrap();
            let q_schema = grammar.quote_strict(schema).unwrap();
            let q_rel_full = format!("{q_schema}.{q_rel}");
            let q_hint_rel_full = format!("{q_schema}.{}", grammar.quote_strict(hint_rel_raw).unwrap());

            // 1. Tree (surfaces schema, relation, index; not alias, partition_parent, hints, or changed_columns).
            let tree = crate::export::format_plan_tree_in(input);
            assert!(tree.contains(&q_rel_full), "{case_label} tree: {tree}");
            assert!(tree.contains(&q_idx), "{case_label} tree: {tree}");
            assert_never_unquoted(
                &tree,
                grammar,
                all_ten,
                &[schema, rel, idx],
                RenderFormat::Plain,
                &format!("{case_label} tree"),
            );

            // 2. where_for_grammar (leaf relation + index) & node_label_for_grammar (leaf relation only).
            let where_text = crate::export::where_for_grammar(&redacted.root, grammar);
            assert_never_unquoted(
                &where_text,
                grammar,
                all_ten,
                &[rel, idx],
                RenderFormat::Plain,
                &format!("{case_label} where"),
            );
            let node_lbl = crate::export::node_label_for_grammar(&redacted.root, grammar);
            assert_never_unquoted(
                &node_lbl,
                grammar,
                all_ten,
                &[rel],
                RenderFormat::Plain,
                &format!("{case_label} node_label"),
            );

            // 3. Markdown (with notes): surfaces schema, relation, index, and all 4 index_hint names.
            //    Lookup-only fields (`alias`, `changed_columns`) and `partition_parent` (insights-only) are not rendered here.
            let md = crate::export::plan_markdown_in(
                crate::insights::PlanInput::for_policy(&plan, policy).unwrap(),
                "Plan",
                &opts,
                "2026-12-07T00:00:00Z",
            );
            assert!(md.contains(&crate::export::markdown::text(&q_rel)), "{case_label} md cell rel: {md}");
            assert!(md.contains(&crate::export::markdown::text(&q_idx)), "{case_label} md cell idx: {md}");
            assert!(md.contains(&crate::export::markdown::code(&q_hint_rel_full)), "{case_label} md hint target: {md}");
            assert_never_unquoted(
                &md,
                grammar,
                all_ten,
                &[schema, rel, idx, hint_rel_raw, hint_eq_raw, hint_ineq_raw, hint_inc_raw],
                RenderFormat::Markdown,
                &format!("{case_label} markdown"),
            );
            assert_markdown_escaping_intact(&md, &format!("{case_label} markdown"));

            // 4. HTML (with notes): surfaces leaf relation and index (HTML plan export does not render schema,
            //    alias, partition_parent, index_hints, or changed_columns).
            let html = crate::export::plan_html_in(
                crate::insights::PlanInput::for_policy(&plan, policy).unwrap(),
                "Plan",
                &opts,
                "2026-12-07T00:00:00Z",
            );
            assert!(html.contains(&crate::export::svg::escape(&q_rel)), "{case_label} html rel: {html}");
            assert!(html.contains(&crate::export::svg::escape(&q_idx)), "{case_label} html idx: {html}");
            assert_never_unquoted(
                &html,
                grammar,
                all_ten,
                &[rel, idx],
                RenderFormat::Html,
                &format!("{case_label} html"),
            );
            assert_html_and_svg_escaping_intact(&html, &format!("{case_label} html"));

            // 5. Standalone SVG: `fit_where_for_grammar` renders full `rel · idx` if <= 27 chars,
            //    falls back to `rel` alone if <= 27 chars, or omits the overflowing quoted label cleanly (R47a-L1).
            let svg = crate::export::svg::diagram_in(input, &std::collections::HashMap::new(), None, "Plan", "p");
            let full_where = format!("{q_rel} · {q_idx}");
            let svg_req: Vec<&str> = if full_where.chars().count() <= 27 {
                vec![rel, idx]
            } else if q_rel.chars().count() <= 27 {
                vec![rel]
            } else {
                assert!(svg.contains("></text>"), "{case_label} long quoted SVG label must be omitted, not cut: {svg}");
                vec![]
            };
            assert_never_unquoted(&svg, grammar, all_ten, &svg_req, RenderFormat::Html, &format!("{case_label} svg"));
            assert_html_and_svg_escaping_intact(&svg, &format!("{case_label} svg"));

            // 6. Plan diff & plan compare text + diff markdown & diff HTML (surface leaf relation and index).
            let mut plan_b = redacted.clone();
            plan_b.root.kind = NodeKind::Scan;
            plan_b.root.names.index = None;
            plan_b.root.index = None;
            plan_b.total_cost = 2_000.0;
            plan_b.root.subtree_cost = 2_000.0;
            plan_b.root.self_cost = 2_000.0;
            let diff = crate::plan_diff::diff_for_admitted_pair(
                crate::insights::PlanInput::for_policy(&redacted, policy).unwrap(),
                "Before",
                crate::insights::PlanInput::for_policy(&plan_b, policy).unwrap(),
                "After",
                Default::default(),
            );
            let mut diff_text = diff.headlines.join("\n");
            for c in &diff.changes {
                diff_text.push('\n');
                diff_text.push_str(&c.title);
                if let Some(d) = &c.detail {
                    diff_text.push('\n');
                    diff_text.push_str(d);
                }
            }
            for s in &diff.scenarios {
                diff_text.push('\n');
                diff_text.push_str(&s.title);
                if let Some(d) = &s.detail {
                    diff_text.push('\n');
                    diff_text.push_str(d);
                }
            }
            assert!(!diff.headlines.is_empty(), "{case_label} expected diff headlines");
            assert_never_unquoted(
                &diff_text,
                grammar,
                all_ten,
                &[rel, idx],
                RenderFormat::Plain,
                &format!("{case_label} diff"),
            );

            let comparison = crate::export::DiffExport {
                before: crate::insights::PlanInput::for_policy(&plan, policy).unwrap(),
                after: crate::insights::PlanInput::for_policy(&plan_b, policy).unwrap(),
                difference: &diff,
                before_name: "Before",
                after_name: "After",
            };
            let diff_md = crate::export::markdown::diff_markdown_for(&comparison, &opts, "2026-12-07T00:00:00Z");
            assert_never_unquoted(
                &diff_md,
                grammar,
                all_ten,
                &[rel, idx],
                RenderFormat::Markdown,
                &format!("{case_label} diff md"),
            );
            assert_markdown_escaping_intact(&diff_md, &format!("{case_label} diff md"));
            let diff_html = crate::export::html::diff_html_for(&comparison, &opts, "2026-12-07T00:00:00Z");
            assert_never_unquoted(
                &diff_html,
                grammar,
                all_ten,
                &[rel, idx],
                RenderFormat::Html,
                &format!("{case_label} diff html"),
            );
            assert_html_and_svg_escaping_intact(&diff_html, &format!("{case_label} diff html"));

            // 7. Insights text (portable insights on the redacted plan, plus `scan_filter` `has_index`
            //    with catalog-attached `table_indexes` so index names are also surfaced on portable-test;
            //    `stale_index_statistics_in` requires MSSQL-owned `columns_without_statistics` and is
            //    tested end-to-end on the MSSQL owner in `adversarial.rs`).
            let insights = crate::insights::insights_in(input);
            assert!(!insights.is_empty(), "{case_label} expected insights to fire on hostile plan");
            let mut insights_text = String::new();
            for item in &insights {
                insights_text.push_str(&item.title);
                insights_text.push('\n');
                insights_text.push_str(&item.detail);
                insights_text.push('\n');
                insights_text.push_str(&item.fix);
                insights_text.push('\n');
                insights_text.push_str(&item.verify);
                insights_text.push('\n');
            }
            let mut with_catalog_idx = redacted.clone();
            with_catalog_idx.root.children[0].facts.table_indexes = Some(vec![culprit_model::plan::PlanIndexColumns {
                name: idx.into(),
                columns: vec!["status".into()],
                hash_columns: None,
            }]);
            for item in
                crate::insights::insights_in(crate::insights::PlanInput::for_policy(&with_catalog_idx, policy).unwrap())
            {
                insights_text.push_str(&item.fix);
                insights_text.push('\n');
            }
            assert_never_unquoted(
                &insights_text,
                grammar,
                all_ten,
                &[schema, rel, idx],
                RenderFormat::Plain,
                &format!("{case_label} insights"),
            );
        }

        // R49a-L1: non-plain column names in `scan_filter` `has_index` (`keys[0]`) render strictly
        // quoted via `format_plan_ident_for_grammar` (end-to-end MSSQL `stale_index_statistics_in`
        // coverage runs in `culprit-core`'s all-engines adversarial suite).
        let hostile_col = "bad col";
        let mut scan_idx_plan = build_plan(rel_raw, idx_raw, schema_raw);
        let scan_child = &mut scan_idx_plan.root.children[0];
        scan_child.predicate = Some(format!(r#""{hostile_col}" = '?'"#));
        scan_child.facts.table_indexes = Some(vec![culprit_model::plan::PlanIndexColumns {
            name: idx_raw.into(),
            columns: vec![hostile_col.into()],
            hash_columns: None,
        }]);
        let scan_idx_input = crate::insights::PlanInput::for_policy(&scan_idx_plan, policy).unwrap();
        let scan_insights = crate::insights::insights_in(scan_idx_input);
        let has_idx_fix = scan_insights.iter().map(|i| i.fix.as_str()).collect::<Vec<_>>().join("\n");
        assert_never_unquoted(
            &has_idx_fix,
            grammar,
            &[hostile_col, idx_raw],
            &[hostile_col, idx_raw],
            RenderFormat::Plain,
            "R49a-L1 scan_filter has_index hostile leading key",
        );
    }
}
