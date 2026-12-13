//! Compilation references belong to the selected QueryPlan, never to the enclosing batch.

use super::{Node, children, names};
use crate::plan::MssqlPlanStatistic;

const SHOWPLAN_NAMESPACE: &str = "http://schemas.microsoft.com/sqlserver/2004/07/showplan";

pub(super) fn read(query_plan: Node<'_, '_>) -> Vec<MssqlPlanStatistic> {
    let namespace = query_plan.tag_name().namespace();
    if namespace.is_some_and(|ns| ns != SHOWPLAN_NAMESPACE) {
        return Vec::new();
    }
    let mut groups = children(query_plan, "OptimizerStatsUsage");
    let Some(usage) = groups.next() else { return Vec::new() };
    if groups.next().is_some() || usage.tag_name().namespace() != namespace {
        return Vec::new();
    }
    children(usage, "StatisticsInfo")
        .filter(|node| node.tag_name().namespace() == namespace)
        .filter_map(statistic)
        .collect()
}

fn statistic(node: Node<'_, '_>) -> Option<MssqlPlanStatistic> {
    if node.has_attribute("Server") {
        return None;
    }
    let relation = names::relation(node)?;
    relation.schema.as_ref()?;
    Some(MssqlPlanStatistic { relation, name: names::attribute(node, "Statistics")? })
}

#[cfg(test)]
mod tests;
