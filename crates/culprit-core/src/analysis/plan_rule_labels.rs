//! Display labels for typed plan rule results used in findings.
use culprit_model::plan::PlanRuleId;
use culprit_model::{catalog_key, i18n};

const LABELS: &[(PlanRuleId, i18n::CatalogKey<'static>)] = &[
    (PlanRuleId::from_static("deep-pagination"), catalog_key!("insight.deep_pagination.rule")),
    (PlanRuleId::from_static("partition-filtering"), catalog_key!("insight.partition_filtering.rule")),
    (PlanRuleId::from_static("cross-table-or"), catalog_key!("insight.cross_table_or.rule")),
    (PlanRuleId::from_static("key-lookups"), catalog_key!("insight.key_lookups.rule")),
    (PlanRuleId::from_static("scan-filter"), catalog_key!("insight.scan_filter.rule")),
    (PlanRuleId::from_static("missing-index-hint"), catalog_key!("insight.missing_index_hint.rule")),
    (PlanRuleId::from_static("implicit-conversion"), catalog_key!("insight.implicit_conversion.rule")),
    (PlanRuleId::from_static("non-sargable"), catalog_key!("insight.non_sargable.rule")),
    (PlanRuleId::from_static("leading-wildcard"), catalog_key!("insight.leading_wildcard.rule")),
    (PlanRuleId::from_static("not-in"), catalog_key!("insight.not_in.rule")),
    (PlanRuleId::from_static("scalar-udf"), catalog_key!("insight.scalar_udf.rule")),
    (PlanRuleId::from_static("parallelism-blocked"), catalog_key!("insight.parallelism_blocked.rule")),
    (PlanRuleId::from_static("parallel-skew"), catalog_key!("insight.parallel_skew.rule")),
    (PlanRuleId::from_static("eager-spool"), catalog_key!("insight.eager_spool.rule")),
    (PlanRuleId::from_static("automatic-index"), catalog_key!("insight.automatic_index.rule")),
    (PlanRuleId::from_static("spill"), catalog_key!("insight.spill.rule")),
    (PlanRuleId::from_static("memory-grant"), catalog_key!("insight.memory_grant.rule")),
    (PlanRuleId::from_static("memory-grant-feedback"), catalog_key!("insight.memory_grant_feedback.rule")),
    (PlanRuleId::from_static("misestimate"), catalog_key!("insight.misestimate.rule")),
    (PlanRuleId::from_static("relational-input-access"), catalog_key!("insight.relational_input_access.rule")),
    (PlanRuleId::from_static("parameter-context"), catalog_key!("insight.parameter_context.rule")),
    (PlanRuleId::from_static("nested-loops"), catalog_key!("insight.nested_loops.rule")),
    (PlanRuleId::from_static("big-sort"), catalog_key!("insight.big_sort.rule")),
    (PlanRuleId::from_static("no-join-predicate"), catalog_key!("insight.no_join_predicate.rule")),
    (PlanRuleId::from_static("missing-statistics"), catalog_key!("insight.missing_statistics.rule")),
    (PlanRuleId::from_static("optimizer-timeout"), catalog_key!("insight.optimizer_timeout.rule")),
    (PlanRuleId::from_static("legacy-ce"), catalog_key!("insight.legacy_ce.rule")),
    (PlanRuleId::from_static("slow-compile"), catalog_key!("insight.slow_compile.rule")),
    (PlanRuleId::from_static("many-to-many"), catalog_key!("insight.many_to_many.rule")),
    (PlanRuleId::from_static("remote-query"), catalog_key!("insight.remote_query.rule")),
    (PlanRuleId::from_static("heap-fetches"), catalog_key!("insight.heap_fetches.rule")),
    (PlanRuleId::from_static("lossy-bitmap"), catalog_key!("insight.lossy_bitmap.rule")),
    (PlanRuleId::from_static("workers-short"), catalog_key!("insight.workers_short.rule")),
    (PlanRuleId::from_static("jit"), catalog_key!("insight.jit.rule")),
    (PlanRuleId::from_static("correlated-subquery"), catalog_key!("insight.correlated_subquery.rule")),
    (PlanRuleId::from_static("join-buffer"), catalog_key!("insight.join_buffer.rule")),
    (PlanRuleId::from_static("temp-table-sort"), catalog_key!("insight.temp_table_sort.rule")),
    (PlanRuleId::from_static("index-ignored"), catalog_key!("insight.index_ignored.rule")),
];

pub(crate) fn label(rule: &PlanRuleId) -> String {
    LABELS.iter().find(|(id, _)| id == rule).map_or_else(|| rule.to_string(), |(_, key)| i18n::t(key, &[]))
}
