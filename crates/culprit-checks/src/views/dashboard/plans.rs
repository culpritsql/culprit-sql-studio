//! Portable plans dashboard tile.

use std::collections::{HashMap, HashSet};

use culprit_check_kit::plan_rule_labels::RuleLabel;
use culprit_model::{
    Severity, catalog_key, format,
    i18n::{self, LabelPosition},
    plan::{PlanRuleId, PortablePlanRule},
    t,
};

use super::{
    ItemKindOutput, MetricFormat, TileItemOutput, TileKeyOutput, TileMetricOutput, TileOutput, TileStatusOutput,
    no_workload, severity_status,
};

/// Short inline/initial labels for the engine-independent [`PortablePlanRule`] set.
pub const PORTABLE_SHORT_RULE_LABELS: &[RuleLabel] = &[
    (PortablePlanRule::CrossTableOr.id(), catalog_key!("view.dashboard.plans.rule.cross_table_or")),
    (PortablePlanRule::ScanFilter.id(), catalog_key!("view.dashboard.plans.rule.scan_filter")),
    (PortablePlanRule::NonSargable.id(), catalog_key!("view.dashboard.plans.rule.non_sargable")),
    (PortablePlanRule::LeadingWildcard.id(), catalog_key!("view.dashboard.plans.rule.leading_wildcard")),
    (PortablePlanRule::NotIn.id(), catalog_key!("view.dashboard.plans.rule.not_in")),
    (PortablePlanRule::ParallelSkew.id(), catalog_key!("view.dashboard.plans.rule.parallel_skew")),
    (PortablePlanRule::Spill.id(), catalog_key!("view.dashboard.plans.rule.spill")),
    (PortablePlanRule::Misestimate.id(), catalog_key!("view.dashboard.plans.rule.misestimate")),
    (PortablePlanRule::NestedLoops.id(), catalog_key!("view.dashboard.plans.rule.nested_loops")),
    (PortablePlanRule::BigSort.id(), catalog_key!("view.dashboard.plans.rule.big_sort")),
    (PortablePlanRule::NoJoinPredicate.id(), catalog_key!("view.dashboard.plans.rule.no_join_predicate")),
    (PortablePlanRule::SlowCompile.id(), catalog_key!("view.dashboard.plans.rule.slow_compile")),
    (PortablePlanRule::CorrelatedSubquery.id(), catalog_key!("view.dashboard.plans.rule.correlated_subquery")),
];

/// A rule as a few words for a sentence, checking engine-owned labels before portable ones.
pub fn short_rule(rule: &str, owner_labels: &[RuleLabel], position: LabelPosition) -> String {
    owner_labels
        .iter()
        .chain(PORTABLE_SHORT_RULE_LABELS.iter())
        .find(|(id, _)| id.as_str() == rule)
        .map_or_else(|| rule.to_string(), |(_, key)| i18n::t(key, &[("position", position.into())]))
}

pub struct PlanInsightEntry {
    pub rule: PlanRuleId,
    pub severity: Severity,
}

pub struct QueryPlanInsightsInput<'a> {
    pub query_id: &'a str,
    pub total_time_ms: f64,
    pub share: f64,
    pub items: Vec<PlanInsightEntry>,
}

pub struct PlansTileInput<'a> {
    pub has_workload: bool,
    pub total_captured: usize,
    pub active_plans: Vec<QueryPlanInsightsInput<'a>>,
    pub missing_reason: Option<String>,
    pub min_share: f64,
    pub owner_short_rule_labels: &'a [RuleLabel],
}

pub fn plans(input: PlansTileInput<'_>) -> TileOutput {
    if !input.has_workload {
        return no_workload(TileKeyOutput::Plans, t!("view.dashboard.no_workload.plans"));
    }
    let total = input.total_captured;
    if input.active_plans.is_empty() {
        if total > 0 {
            let mut tile = TileOutput::new(
                TileKeyOutput::Plans,
                TileStatusOutput::Info,
                t!("view.dashboard.plans.all_history", count = total.to_string()),
            );
            tile.metrics = vec![
                TileMetricOutput::measured(
                    "captured",
                    catalog_key!("view.dashboard.plans.metric.current"),
                    Some(0.0),
                    MetricFormat::Integer,
                ),
                TileMetricOutput::measured(
                    "all",
                    catalog_key!("view.dashboard.metric.with_plans"),
                    Some(total as f64),
                    MetricFormat::Integer,
                ),
            ];
            tile.detail = Some(t!("view.dashboard.plans.history_detail"));
            return tile;
        }
        let mut tile = TileOutput::new(
            TileKeyOutput::Plans,
            TileStatusOutput::Unavailable,
            match input.missing_reason {
                Some(reason) => t!("view.dashboard.plans.none_captured_because", reason = reason),
                None => t!("view.dashboard.plans.none_captured"),
            },
        );
        tile.detail = Some(t!("view.dashboard.plans.none_detail"));
        return tile;
    }

    struct Group<'a> {
        plans: usize,
        share: f64,
        severity: Severity,
        top_query_id: &'a str,
        top_total_time_ms: f64,
    }
    let mut groups: HashMap<PlanRuleId, Group<'_>> = HashMap::new();
    let mut flagged = 0;
    let mut observations = 0;
    for entry in &input.active_plans {
        if !entry.items.is_empty() {
            observations += 1;
        }
        let found: Vec<&PlanInsightEntry> = entry.items.iter().filter(|i| i.severity > Severity::Low).collect();
        if found.is_empty() {
            continue;
        }
        flagged += 1;
        let mut rules = HashSet::new();
        for i in found {
            if !rules.insert(i.rule.clone()) {
                continue;
            }
            let g = groups.entry(i.rule.clone()).or_insert(Group {
                plans: 0,
                share: 0.0,
                severity: i.severity,
                top_query_id: entry.query_id,
                top_total_time_ms: entry.total_time_ms,
            });
            g.plans += 1;
            g.share += entry.share;
            g.severity = g.severity.max(i.severity);
            if entry.total_time_ms > g.top_total_time_ms {
                g.top_query_id = entry.query_id;
                g.top_total_time_ms = entry.total_time_ms;
            }
        }
    }
    let captured = input.active_plans.len();
    let mut ranked: Vec<(PlanRuleId, Group<'_>)> = groups.into_iter().collect();
    ranked.sort_by(|a, b| b.1.severity.cmp(&a.1.severity).then(b.1.share.total_cmp(&a.1.share)).then(a.0.cmp(&b.0)));
    let (status, takeaway) = match ranked.first() {
        None if observations > 0 => (
            TileStatusOutput::Info,
            t!("view.dashboard.plans.observations", n = observations, count = observations.to_string()),
        ),
        None => (TileStatusOutput::Good, t!("view.dashboard.plans.clean", n = captured, count = captured.to_string())),
        Some((rule, g)) => {
            let status = if (g.severity == Severity::High && g.share >= input.min_share)
                || (g.severity == Severity::Medium && g.share >= 0.1)
            {
                TileStatusOutput::Watch
            } else {
                TileStatusOutput::Info
            };
            let what = short_rule(rule.as_str(), input.owner_short_rule_labels, LabelPosition::Inline);
            let share = format::percent(g.share.min(1.0));
            let (flagged_count, captured_count) = (flagged.to_string(), captured.to_string());
            let takeaway = if flagged == 1 {
                t!("view.dashboard.plans.one_flagged", n = captured, count = captured_count, rule = what, share = share)
            } else if g.plans == 1 {
                t!(
                    "view.dashboard.plans.costliest",
                    flagged = flagged_count,
                    captured = captured_count,
                    rule = what,
                    share = share
                )
            } else {
                t!(
                    "view.dashboard.plans.shows_up",
                    n = g.plans,
                    flagged = flagged_count,
                    captured = captured_count,
                    rule = what,
                    count = g.plans.to_string(),
                    share = share
                )
            };
            (status, takeaway)
        }
    };
    let mut tile = TileOutput::new(TileKeyOutput::Plans, status, takeaway);
    let excluded = total - captured;
    let mut coverage = t!("view.dashboard.plans.coverage", n = captured, captured = captured.to_string(),);
    if excluded > 0 {
        coverage.push(' ');
        coverage.push_str(&t!("view.dashboard.plans.excluded", n = excluded, count = excluded.to_string()));
    }
    tile.detail = Some(coverage);
    tile.metrics = vec![
        TileMetricOutput::measured(
            "captured",
            catalog_key!("view.dashboard.plans.metric.current"),
            Some(captured as f64),
            MetricFormat::Integer,
        ),
        TileMetricOutput::measured(
            "flagged",
            catalog_key!("view.dashboard.plans.metric.flagged"),
            Some(flagged as f64),
            MetricFormat::Integer,
        ),
    ];
    tile.items = ranked
        .iter()
        .take(4)
        .map(|(rule, g)| {
            let mut item = TileItemOutput::new(
                ItemKindOutput::Rule,
                rule.as_str().to_owned(),
                short_rule(rule.as_str(), input.owner_short_rule_labels, LabelPosition::Initial),
            );
            item.value = Some(t!("view.dashboard.plans.count", n = g.plans, count = g.plans.to_string()));
            item.share = Some(g.share.min(1.0));
            item.status = Some(severity_status(g.severity));
            item.query_id = Some(g.top_query_id.to_string());
            item
        })
        .collect();
    tile
}
