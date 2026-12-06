//! Display labels for portable plan rules, extended by engine-declared rule labels at call sites.
use culprit_model::plan::{PlanRuleId, PortablePlanRule};
use culprit_model::{catalog_key, i18n};

/// Mapping from a plan rule identifier to its localized display label key.
pub type RuleLabel = (PlanRuleId, i18n::CatalogKey<'static>);

/// Display labels for the engine-independent [`PortablePlanRule`] set.
pub const PORTABLE_LABELS: &[RuleLabel] = &[
    (PortablePlanRule::DeepPagination.id(), catalog_key!("insight.deep_pagination.rule")),
    (PortablePlanRule::CrossTableOr.id(), catalog_key!("insight.cross_table_or.rule")),
    (PortablePlanRule::ScanFilter.id(), catalog_key!("insight.scan_filter.rule")),
    (PortablePlanRule::NonSargable.id(), catalog_key!("insight.non_sargable.rule")),
    (PortablePlanRule::LeadingWildcard.id(), catalog_key!("insight.leading_wildcard.rule")),
    (PortablePlanRule::NotIn.id(), catalog_key!("insight.not_in.rule")),
    (PortablePlanRule::ParallelSkew.id(), catalog_key!("insight.parallel_skew.rule")),
    (PortablePlanRule::Spill.id(), catalog_key!("insight.spill.rule")),
    (PortablePlanRule::Misestimate.id(), catalog_key!("insight.misestimate.rule")),
    (PortablePlanRule::RelationalInputAccess.id(), catalog_key!("insight.relational_input_access.rule")),
    (PortablePlanRule::ParameterContext.id(), catalog_key!("insight.parameter_context.rule")),
    (PortablePlanRule::NestedLoops.id(), catalog_key!("insight.nested_loops.rule")),
    (PortablePlanRule::BigSort.id(), catalog_key!("insight.big_sort.rule")),
    (PortablePlanRule::NoJoinPredicate.id(), catalog_key!("insight.no_join_predicate.rule")),
    (PortablePlanRule::SlowCompile.id(), catalog_key!("insight.slow_compile.rule")),
    (PortablePlanRule::CorrelatedSubquery.id(), catalog_key!("insight.correlated_subquery.rule")),
];

/// Render a plan rule's label using engine-owned labels first, then portable rule labels, then the raw ID.
pub fn label_with(rule: &PlanRuleId, owner_labels: &[RuleLabel]) -> String {
    owner_labels
        .iter()
        .chain(PORTABLE_LABELS.iter())
        .find(|(id, _)| id == rule)
        .map_or_else(|| rule.to_string(), |(_, key)| i18n::t(key, &[]))
}

/// Render a portable plan rule's label without engine-specific rule extensions.
pub fn portable_label(rule: &PlanRuleId) -> String {
    label_with(rule, &[])
}
