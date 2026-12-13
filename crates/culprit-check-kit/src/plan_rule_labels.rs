//! The plan check consumes labels and evidence roles from the same declaration.
use culprit_model::finding::FindingCause;
use culprit_model::plan::{PlanRuleId, PortablePlanRule};
use culprit_model::{catalog_key, i18n};

/// Short labels used for dashboard summaries.
pub type RuleLabel = (PlanRuleId, i18n::CatalogKey<'static>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InsightRole {
    Standalone,
    /// Another check already produces the finding for this evidence.
    Covered,
    /// A time measured for the whole plan, independent of any step's share.
    TimedRoot,
    /// The catalog can qualify lookup work and its possible covering columns.
    KeyLookup,
    /// A contributing cause used when combining findings for the same subject.
    Cause(FindingCause),
}

pub struct InsightRule {
    pub id: PlanRuleId,
    pub label: i18n::CatalogKey<'static>,
    pub role: InsightRole,
}

impl InsightRule {
    pub const fn new(id: PlanRuleId, label: i18n::CatalogKey<'static>, role: InsightRole) -> Self {
        Self { id, label, role }
    }
}

pub(crate) const PORTABLE_RULES: &[InsightRule] = &[
    InsightRule::new(
        PortablePlanRule::DeepPagination.id(),
        catalog_key!("insight.deep_pagination.rule"),
        InsightRole::Standalone,
    ),
    InsightRule::new(
        PortablePlanRule::CrossTableOr.id(),
        catalog_key!("insight.cross_table_or.rule"),
        InsightRole::Standalone,
    ),
    InsightRule::new(PortablePlanRule::ScanFilter.id(), catalog_key!("insight.scan_filter.rule"), InsightRole::Covered),
    InsightRule::new(
        PortablePlanRule::NonSargable.id(),
        catalog_key!("insight.non_sargable.rule"),
        InsightRole::Cause(FindingCause::PredicateRewrite),
    ),
    InsightRule::new(
        PortablePlanRule::LeadingWildcard.id(),
        catalog_key!("insight.leading_wildcard.rule"),
        InsightRole::Cause(FindingCause::PredicateRewrite),
    ),
    InsightRule::new(PortablePlanRule::NotIn.id(), catalog_key!("insight.not_in.rule"), InsightRole::Standalone),
    InsightRule::new(
        PortablePlanRule::ParallelSkew.id(),
        catalog_key!("insight.parallel_skew.rule"),
        InsightRole::Standalone,
    ),
    InsightRule::new(PortablePlanRule::Spill.id(), catalog_key!("insight.spill.rule"), InsightRole::Covered),
    InsightRule::new(
        PortablePlanRule::Misestimate.id(),
        catalog_key!("insight.misestimate.rule"),
        InsightRole::Standalone,
    ),
    InsightRule::new(
        PortablePlanRule::RelationalInputAccess.id(),
        catalog_key!("insight.relational_input_access.rule"),
        InsightRole::Standalone,
    ),
    InsightRule::new(
        PortablePlanRule::ParameterContext.id(),
        catalog_key!("insight.parameter_context.rule"),
        InsightRole::Standalone,
    ),
    InsightRule::new(
        PortablePlanRule::NestedLoops.id(),
        catalog_key!("insight.nested_loops.rule"),
        InsightRole::Standalone,
    ),
    InsightRule::new(
        PortablePlanRule::BigSort.id(),
        catalog_key!("insight.big_sort.rule"),
        InsightRole::Cause(FindingCause::Sort),
    ),
    InsightRule::new(
        PortablePlanRule::NoJoinPredicate.id(),
        catalog_key!("insight.no_join_predicate.rule"),
        InsightRole::Covered,
    ),
    InsightRule::new(
        PortablePlanRule::SlowCompile.id(),
        catalog_key!("insight.slow_compile.rule"),
        InsightRole::TimedRoot,
    ),
    InsightRule::new(
        PortablePlanRule::CorrelatedSubquery.id(),
        catalog_key!("insight.correlated_subquery.rule"),
        InsightRole::Standalone,
    ),
];
