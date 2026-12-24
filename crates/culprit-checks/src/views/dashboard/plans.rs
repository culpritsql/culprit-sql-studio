//! Portable plans dashboard tile.

use std::collections::{HashMap, HashSet};

use crate::plan_presentation::PlanInput;
use culprit_check_kit::{plan_rule_labels::RuleLabel, statement_handle::check_query_plan_view};
use culprit_model::{
    Capability, ServerInfo, Severity, catalog_key,
    engine_access::CheckPlans,
    format,
    i18n::{self, LabelPosition},
    plan::{NativePlanFacts, PlanInsights, PlanRuleId, PlanWire, PortablePlanRule},
    t,
    workload::QueryStat,
};

use super::{evidence::DashboardQueries, no_workload, severity_status};
use culprit_model::reports::dashboard::{ItemKind, MetricFormat, Tile, TileItem, TileKey, TileMetric, TileStatus};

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

/// The statistics tile counts all admitted plans, including historical queries
/// that do not warrant current advice.
pub struct DashboardPlans<'a> {
    /// Nothing without query history.
    summary: Option<PlanSummary<'a>>,
    owner_labels: &'a [RuleLabel],
}

impl DashboardPlans<'_> {
    pub(super) fn total_captured(&self) -> usize {
        self.summary.as_ref().map_or(0, |summary| summary.total)
    }

    pub(super) fn tile(&self, server: &ServerInfo) -> Tile {
        match &self.summary {
            Some(summary) => summary.tile(server, self.owner_labels),
            None => no_workload(TileKey::Plans, t!("view.dashboard.no_workload.plans")),
        }
    }
}

pub fn plans<'a, F: NativePlanFacts, C, V, W>(
    queries: &DashboardQueries<'a, PlanWire<F>, C, V, W>,
    plans: CheckPlans<'_>,
    owner_labels: &'a [RuleLabel],
    mut analyze: impl FnMut(&'a QueryStat<PlanWire<F>, C, V, W>, PlanInput<'a, F>) -> PlanInsights,
) -> DashboardPlans<'a> {
    if queries.workload.is_none() {
        return DashboardPlans { summary: None, owner_labels };
    }
    let mut summary = PlanSummary::default();
    for row in &queries.rows {
        let Some(view) = check_query_plan_view(row.query, Some(plans)) else { continue };
        summary.total += 1;
        if !row.is_history {
            let findings = analyze(row.query, PlanInput::from_view(view));
            summary.observe(&row.query.id, row.query.total_time_ms, row.share, findings);
        }
    }
    DashboardPlans { summary: Some(summary), owner_labels }
}

const MIN_MEDIUM_SHARE: f64 = 0.1;

struct Group<'a> {
    plans: usize,
    share: f64,
    severity: Severity,
    top_query_id: &'a str,
    top_total_time_ms: f64,
}

#[derive(Default)]
struct PlanSummary<'a> {
    total: usize,
    captured: usize,
    observations: usize,
    flagged: usize,
    groups: HashMap<PlanRuleId, Group<'a>>,
}

impl<'a> PlanSummary<'a> {
    fn observe(&mut self, id: &'a str, time_ms: f64, share: f64, findings: PlanInsights) {
        self.captured += 1;
        if !findings.items.is_empty() {
            self.observations += 1;
        }
        let mut rules = HashSet::new();
        for insight in findings.items.iter().filter(|item| item.severity > Severity::Low) {
            if !rules.insert(&insight.rule) {
                continue;
            }
            let group = self.groups.entry(insight.rule.clone()).or_insert(Group {
                plans: 0,
                share: 0.0,
                severity: insight.severity,
                top_query_id: id,
                top_total_time_ms: time_ms,
            });
            group.plans += 1;
            group.share += share;
            group.severity = group.severity.max(insight.severity);
            if time_ms > group.top_total_time_ms {
                group.top_query_id = id;
                group.top_total_time_ms = time_ms;
            }
        }
        if !rules.is_empty() {
            self.flagged += 1;
        }
    }

    fn tile(&self, server: &ServerInfo, owner_short_rule_labels: &[RuleLabel]) -> Tile {
        let &Self { total, captured, observations, flagged, ref groups } = self;
        if captured == 0 {
            return empty_tile(server, total);
        }
        let mut ranked: Vec<_> = groups.iter().collect();
        ranked.sort_by(|a, b| b.1.severity.cmp(&a.1.severity).then(b.1.share.total_cmp(&a.1.share)).then(a.0.cmp(b.0)));
        let (status, takeaway) = match ranked.first() {
            None if observations > 0 => (
                TileStatus::Info,
                t!(
                    "view.dashboard.plans.observations",
                    n = observations,
                    count = format::digits(observations.to_string())
                ),
            ),
            None => (
                TileStatus::Good,
                t!("view.dashboard.plans.clean", n = captured, count = format::digits(captured.to_string())),
            ),
            Some((rule, g)) => {
                let status = if (g.severity == Severity::High && g.share >= crate::plan_insights::MIN_SHARE)
                    || (g.severity == Severity::Medium && g.share >= MIN_MEDIUM_SHARE)
                {
                    TileStatus::Watch
                } else {
                    TileStatus::Info
                };
                let what = short_rule(rule.as_str(), owner_short_rule_labels, LabelPosition::Inline);
                let share = format::percent(g.share.min(1.0));
                let (flagged_count, captured_count) =
                    (format::digits(flagged.to_string()), format::digits(captured.to_string()));
                let takeaway = if flagged == 1 {
                    t!(
                        "view.dashboard.plans.one_flagged",
                        n = captured,
                        count = captured_count,
                        rule = what,
                        share = share
                    )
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
                        count = format::digits(g.plans.to_string()),
                        share = share
                    )
                };
                (status, takeaway)
            }
        };
        let mut tile = Tile::new(TileKey::Plans, status, takeaway);
        let excluded = total - captured;
        let mut coverage =
            t!("view.dashboard.plans.coverage", n = captured, captured = format::digits(captured.to_string()),);
        if excluded > 0 {
            coverage.push(' ');
            coverage.push_str(&t!(
                "view.dashboard.plans.excluded",
                n = excluded,
                count = format::digits(excluded.to_string())
            ));
        }
        tile.detail = Some(coverage);
        tile.metrics = vec![
            TileMetric::measured(
                "captured",
                catalog_key!("view.dashboard.plans.metric.current"),
                Some(captured as f64),
                MetricFormat::Integer,
            ),
            TileMetric::measured(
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
                let mut item = TileItem::new(
                    ItemKind::Rule,
                    rule.as_str().to_owned(),
                    short_rule(rule.as_str(), owner_short_rule_labels, LabelPosition::Initial),
                );
                item.value =
                    Some(t!("view.dashboard.plans.count", n = g.plans, count = format::digits(g.plans.to_string())));
                item.share = Some(g.share.min(1.0));
                item.status = Some(severity_status(g.severity));
                item.query_id = Some(g.top_query_id.to_string());
                item
            })
            .collect();
        tile
    }
}

fn empty_tile(server: &ServerInfo, total: usize) -> Tile {
    if total > 0 {
        let mut tile = Tile::new(
            TileKey::Plans,
            TileStatus::Info,
            t!("view.dashboard.plans.all_history", count = format::digits(total.to_string())),
        );
        tile.metrics = vec![
            TileMetric::measured(
                "captured",
                catalog_key!("view.dashboard.plans.metric.current"),
                Some(0.0),
                MetricFormat::Integer,
            ),
            TileMetric::measured(
                "all",
                catalog_key!("view.dashboard.metric.with_plans"),
                Some(total as f64),
                MetricFormat::Integer,
            ),
        ];
        tile.detail = Some(t!("view.dashboard.plans.history_detail"));
        return tile;
    }
    let missing_reason = [Capability::QueryPlans, Capability::EstimatedPlans, Capability::GenericPlans]
        .into_iter()
        .find_map(|capability| server.missing.iter().find(|missing| missing.capability == capability))
        .map(|missing| missing.reason.to_string());
    let mut tile = Tile::new(
        TileKey::Plans,
        TileStatus::Unavailable,
        match missing_reason {
            Some(reason) => t!("view.dashboard.plans.none_captured_because", reason = reason),
            None => t!("view.dashboard.plans.none_captured"),
        },
    );
    tile.detail = Some(t!("view.dashboard.plans.none_detail"));
    tile
}

#[cfg(test)]
mod tests;
