//! SQL Server's built-in insight contributions, reached only for this admitted owner.
use std::collections::BTreeMap;

use culprit_model::plan::{
    ContributionInput, InsightArea, InsightDraft as Draft, MISESTIMATE_FACTOR, NodeKind, PlanFacts, PlanInsight,
    PlanKind, PlanNode, PlanWarning, PortablePlan,
};
use culprit_model::sql::{clean_identifier, split_top_level_and as top_level_and};
use culprit_model::{PlanPolicy, PlanRuleId, Result, Severity, format, t};

use super::MssqlPlanFacts;

mod conversions;
mod indexes;
mod memory;
mod parameters;
mod predicates;
mod query;
mod statistics;

pub use conversions::{ConversionEffect, ConversionEvidence, conversion_evidence};
pub use indexes::original_indexed_view_input;
pub use parameters::{
    LookupReadComparison, RetainedParameterMechanism, lookup_read_comparison, retained_parameter_mechanism,
};
pub use predicates::{MismatchAdvice, current_conversions, mismatch_fix};
pub use statistics::{StaleIndexStatistics, stale_index_statistics, stale_index_statistics_detail};

const MANY_RUNS: f64 = 1_000.0;
const MANY_ROWS: f64 = 10_000.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MssqlPlanRule {
    KeyLookups,
    MissingIndexHint,
    ImplicitConversion,
    ScalarUdf,
    ParallelismBlocked,
    EagerSpool,
    MemoryGrant,
    MemoryGrantFeedback,
    MissingStatistics,
    OptimizerTimeout,
    LegacyCe,
    ManyToMany,
    RemoteQuery,
}

impl MssqlPlanRule {
    pub const fn id(self) -> PlanRuleId {
        PlanRuleId::from_static(match self {
            Self::KeyLookups => "key-lookups",
            Self::MissingIndexHint => "missing-index-hint",
            Self::ImplicitConversion => "implicit-conversion",
            Self::ScalarUdf => "scalar-udf",
            Self::ParallelismBlocked => "parallelism-blocked",
            Self::EagerSpool => "eager-spool",
            Self::MemoryGrant => "memory-grant",
            Self::MemoryGrantFeedback => "memory-grant-feedback",
            Self::MissingStatistics => "missing-statistics",
            Self::OptimizerTimeout => "optimizer-timeout",
            Self::LegacyCe => "legacy-ce",
            Self::ManyToMany => "many-to-many",
            Self::RemoteQuery => "remote-query",
        })
    }
}

/// SQL Server plan rules downgraded to Low when the statement is historical or immaterial.
pub const ADVICE_DOWNGRADE_RULES: &[PlanRuleId] = &[MssqlPlanRule::MissingStatistics.id()];

/// Display labels for SQL Server's engine-specific plan rules.
#[cfg(feature = "native-profile")]
pub const PLAN_RULE_LABELS: &[(PlanRuleId, culprit_model::i18n::CatalogKey<'static>)] = &[
    (MssqlPlanRule::KeyLookups.id(), culprit_model::catalog_key!("insight.key_lookups.rule")),
    (MssqlPlanRule::MissingIndexHint.id(), culprit_model::catalog_key!("insight.missing_index_hint.rule")),
    (MssqlPlanRule::ImplicitConversion.id(), culprit_model::catalog_key!("insight.implicit_conversion.rule")),
    (MssqlPlanRule::ScalarUdf.id(), culprit_model::catalog_key!("insight.scalar_udf.rule")),
    (MssqlPlanRule::ParallelismBlocked.id(), culprit_model::catalog_key!("insight.parallelism_blocked.rule")),
    (MssqlPlanRule::EagerSpool.id(), culprit_model::catalog_key!("insight.eager_spool.rule")),
    (MssqlPlanRule::MemoryGrant.id(), culprit_model::catalog_key!("insight.memory_grant.rule")),
    (MssqlPlanRule::MemoryGrantFeedback.id(), culprit_model::catalog_key!("insight.memory_grant_feedback.rule")),
    (MssqlPlanRule::MissingStatistics.id(), culprit_model::catalog_key!("insight.missing_statistics.rule")),
    (MssqlPlanRule::OptimizerTimeout.id(), culprit_model::catalog_key!("insight.optimizer_timeout.rule")),
    (MssqlPlanRule::LegacyCe.id(), culprit_model::catalog_key!("insight.legacy_ce.rule")),
    (MssqlPlanRule::ManyToMany.id(), culprit_model::catalog_key!("insight.many_to_many.rule")),
    (MssqlPlanRule::RemoteQuery.id(), culprit_model::catalog_key!("insight.remote_query.rule")),
];

pub(super) fn contribute(
    input: ContributionInput<'_>,
    _native: Option<&MssqlPlanFacts>,
    out: &mut Vec<PlanInsight>,
) -> Result<()> {
    if input.plan.engine != crate::ID || *input.policy.id != crate::ID {
        return Err(super::invalid_data());
    }
    let cx = Cx::new(input.plan, input.policy);
    let rules: &[fn(&Cx<'_>) -> Vec<Draft>] = &[
        indexes::key_lookups,
        indexes::missing_index_hint,
        query::implicit_conversion,
        query::scalar_udf,
        query::parallelism_blocked,
        indexes::eager_spool,
        memory::memory_grant,
        memory::memory_grant_feedback,
        statistics::missing_statistics,
        query::optimizer_limits,
        indexes::many_to_many,
        query::remote_query,
    ];
    let mut owned: Vec<PlanInsight> = Vec::new();
    for rule in rules {
        for draft in rule(&cx) {
            if owned.iter().any(|seen| seen.rule == draft.rule && seen.nodes.first() == draft.nodes.first())
                || on_system_objects(&cx, &draft)
                || indexes::is_original_indexed_view(&cx, &draft)
            {
                continue;
            }
            owned.push(draft.finish(cx.plan, cx.policy));
        }
    }
    out.extend(owned);
    Ok(())
}

struct Cx<'a> {
    plan: &'a PortablePlan,
    policy: &'static PlanPolicy,
    nodes: Vec<&'a PlanNode>,
    node_ids_unique: bool,
    parent: BTreeMap<u32, &'a PlanNode>,
    total: f64,
}

impl<'a> Cx<'a> {
    fn new(plan: &'a PortablePlan, policy: &'static PlanPolicy) -> Self {
        let nodes = plan.nodes();
        let parent = nodes.iter().flat_map(|node| node.children.iter().map(|child| (child.id, *node))).collect();
        let total = plan.total_cost.max(plan.root.subtree_cost).max(nodes.iter().map(|node| node.self_cost).sum());
        Self {
            plan,
            policy,
            nodes,
            node_ids_unique: plan.root.has_unique_node_ids(),
            parent,
            total: if total > 0.0 { total } else { 1.0 },
        }
    }

    fn share(&self, node: &PlanNode) -> f64 {
        (node.self_cost / self.total).clamp(0.0, 1.0)
    }

    fn subtree(&self, node: &PlanNode) -> f64 {
        (node.subtree_cost / self.total).clamp(0.0, 1.0)
    }

    fn states_share(&self, nodes: &[u32]) -> bool {
        self.plan.weighed()
            && culprit_model::plan::does_real_work_for(self.plan, || {
                self.policy.plan_work_threshold(self.plan.cost_input())
            })
            && self.plan.uncosted_steps_for(|| self.policy.has_uncosted_plan_sort_and_temp_steps()).is_empty()
            && !self.plan.guesses().iter().any(|(id, _)| nodes.contains(id))
    }

    fn node(&self, id: u32) -> Option<&'a PlanNode> {
        self.nodes.iter().find(|node| node.id == id).copied()
    }

    fn parent(&self, node: &PlanNode) -> Option<&'a PlanNode> {
        self.parent.get(&node.id).copied()
    }

    fn ancestors(&self, node: &PlanNode) -> impl Iterator<Item = &'a PlanNode> + '_ {
        let mut current = self.parent(node);
        std::iter::from_fn(move || {
            let parent = current?;
            current = self.parent(parent);
            Some(parent)
        })
        .take(self.nodes.len())
    }

    fn statement(&self) -> String {
        self.plan.statement.as_deref().unwrap_or_default().to_ascii_lowercase()
    }
}

fn on_system_objects(cx: &Cx<'_>, draft: &Draft) -> bool {
    if !matches!(draft.area, InsightArea::Index | InsightArea::Query | InsightArea::Statistics) {
        return false;
    }
    let mut involved = Vec::new();
    if draft.nodes.is_empty() {
        involved.extend(cx.nodes.iter().copied());
    }
    for node in draft.nodes.iter().filter_map(|id| cx.node(*id)) {
        if draft.subtree || node.object.is_none() {
            node.walk(&mut involved);
        } else {
            involved.push(node);
        }
    }
    let mut qualified =
        cx.nodes.iter().filter_map(|node| node.object.as_deref()).filter(|name| name.contains('.')).peekable();
    let catalog_plan = cx.policy.infer_unqualified_catalog_objects()
        && qualified.peek().is_some()
        && qualified.all(|name| cx.policy.is_system_object(name));
    let mut objects = involved.into_iter().filter_map(|node| node.object.as_deref()).peekable();
    objects.peek().is_some()
        && objects.all(|name| cx.policy.is_system_object(name) || (catalog_plan && !name.contains('.')))
}

fn rows_out(n: &PlanNode) -> f64 {
    n.act_rows.unwrap_or_else(|| n.est_rows_total())
}

fn rows_read(n: &PlanNode) -> f64 {
    n.rows_read_total().unwrap_or_else(|| rows_out(n))
}

fn relation_has_non_plain(relation: &culprit_model::PlanRelationName, grammar: &culprit_model::GrammarProfile) -> bool {
    relation
        .catalog
        .iter()
        .chain(&relation.schema)
        .chain(std::iter::once(&relation.relation))
        .any(|part| !grammar.is_regular_identifier(part.as_str()))
}

fn object_label(n: &PlanNode, grammar: &culprit_model::GrammarProfile) -> Option<String> {
    if let Some(relation) = &n.names.relation
        && (n.object.is_none() || relation_has_non_plain(relation, grammar))
    {
        return Some(culprit_model::plan::format_plan_relation_for_grammar(relation, grammar));
    }
    n.object.clone()
}

fn what_for(n: &PlanNode, grammar: &culprit_model::GrammarProfile) -> String {
    object_label(n, grammar).unwrap_or_else(|| n.op.clone())
}

fn first_object(n: &PlanNode) -> Option<String> {
    first_object_node(n).and_then(|node| {
        node.object
            .clone()
            .or_else(|| node.names.relation.as_ref().map(|rel| rel.relation.as_str().to_owned()))
    })
}

fn first_object_leaf_label(n: &PlanNode, grammar: &culprit_model::GrammarProfile) -> Option<String> {
    let node = first_object_node(n)?;
    node.names
        .relation
        .as_ref()
        .map(|relation| culprit_model::plan::format_plan_ident_for_grammar(relation.relation.as_str(), grammar))
        .or_else(|| node.object.as_deref().map(table_leaf))
}

fn first_object_node(n: &PlanNode) -> Option<&PlanNode> {
    if n.names.relation.is_some() || n.object.is_some() {
        return Some(n);
    }
    n.children.iter().find_map(first_object_node)
}

fn plural_n(n: f64) -> f64 {
    if (n - 1.0).abs() < 0.05 { 1.0 } else { n }
}

fn known(yes: bool) -> &'static str {
    if yes { "true" } else { "false" }
}

fn rows_text(n: f64) -> String {
    if n >= 10.0 { format::count(n.round()) } else { format::count((n * 10.0).round() / 10.0) }
}

fn conditions(n: &PlanNode) -> String {
    [n.seek_predicate.as_deref(), n.predicate.as_deref()].into_iter().flatten().collect::<Vec<_>>().join(" AND ")
}

pub(super) fn qualified_relation(
    dialect: &dyn culprit_model::dialect::Dialect,
    name: &culprit_model::PlanRelationName,
) -> Option<String> {
    let schema = name.schema.as_ref()?.as_str();
    let relation = name.relation.as_str();
    Some(match &name.catalog {
        Some(catalog) => dialect.qualified(&[catalog.as_str(), schema, relation]),
        None => dialect.qualified(&[schema, relation]),
    })
}

fn table_leaf(table: &str) -> String {
    clean_identifier(table.rsplit('.').next().unwrap_or(table))
}

fn relational_input_kind(n: &PlanNode) -> Option<culprit_model::plan_facts::RelationalInputKind> {
    n.facts().relational_input.map(|input| input.qualified_kind()).or_else(|| {
        n.object
            .as_deref()
            .map(table_leaf)
            .filter(|name| name.starts_with(['@', '#']))
            .map(|_| culprit_model::plan_facts::RelationalInputKind::Unknown)
    })
}

fn elapsed_ms(plan: &PortablePlan) -> Option<f64> {
    plan.facts()
        .elapsed_ms
        .or_else(|| plan.root.act_time_ms.filter(|_| plan.kind == PlanKind::Actual))
        .filter(|ms| ms.is_finite() && *ms >= 0.0 && (*ms > 0.0 || culprit_model::plan::self_times(plan).is_some()))
}

fn has_actuals(plan: &PortablePlan) -> bool {
    plan.kind == PlanKind::Actual || plan.nodes().iter().any(|n| n.act_rows.is_some())
}
