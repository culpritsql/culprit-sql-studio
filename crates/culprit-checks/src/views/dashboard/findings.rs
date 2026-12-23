//! Portable findings dashboard tile.

use culprit_check_kit::workload_finding::window_phrase;
use culprit_model::{
    Severity, catalog_key,
    finding::{Finding, RecordedFindingMessages},
    format, t,
    workload::Workload,
};

use super::severity_status;
use crate::summary::findings::{FindingSummary, MIN_HEADLINE_SHARE};
use culprit_model::reports::dashboard::{ItemKind, MetricFormat, Tile, TileItem, TileKey, TileMetric, TileStatus};

pub fn findings<'a, P, C, V, W, F: RecordedFindingMessages + 'a>(
    workload: Option<&Workload<P, C, V, W>>,
    findings: impl IntoIterator<Item = &'a Finding<F>>,
) -> Tile {
    let summary = FindingSummary::of(workload, findings);
    let count = |severity| summary.by_severity.get(&severity).copied().unwrap_or_default();
    let (high, medium, low) = (count(Severity::High), count(Severity::Medium), count(Severity::Low));
    let stopped = summary.stopped.count;
    let context = summary.context;
    let status = if high > 0 {
        TileStatus::Bad
    } else if medium > 0 {
        TileStatus::Watch
    } else if low > 0 {
        TileStatus::Info
    } else {
        TileStatus::Good
    };
    let top = &summary.top;
    let touched = summary.impact.share.unwrap_or_default();
    let n = summary.opportunities;
    let count_str = format::digits(n.to_string());
    let takeaway = if n == 0 {
        match workload.map(window_phrase) {
            Some(span) => t!("view.dashboard.findings.nothing_over", span = span),
            None => t!("view.dashboard.findings.nothing"),
        }
    } else if let Some(cost) = summary.impact.cost.filter(|_| touched >= MIN_HEADLINE_SHARE) {
        t!("view.dashboard.findings.top_cost", n = n, count = &count_str, cost = cost.render())
    } else if touched >= MIN_HEADLINE_SHARE && top.len() == 1 {
        t!("view.dashboard.findings.top_one_share", n = n, count = &count_str, share = format::percent(touched))
    } else if touched >= MIN_HEADLINE_SHARE {
        t!(
            "view.dashboard.findings.top_share",
            n = n,
            count = &count_str,
            top = format::digits(top.len().to_string()),
            share = format::percent(touched)
        )
    } else if high > 0 {
        t!("view.dashboard.findings.high", n = n, count = &count_str, high = format::digits(high.to_string()))
    } else {
        t!("view.dashboard.findings.none_high", n = n, count = &count_str)
    };
    let mut tile = Tile::new(TileKey::Findings, status, takeaway);
    tile.metrics = vec![
        TileMetric::measured(
            "high",
            catalog_key!("view.dashboard.findings.metric.high"),
            Some(high as f64),
            MetricFormat::Integer,
        ),
        TileMetric::measured(
            "medium",
            catalog_key!("view.dashboard.findings.metric.medium"),
            Some(medium as f64),
            MetricFormat::Integer,
        ),
        TileMetric::measured(
            "low",
            catalog_key!("view.dashboard.findings.metric.low"),
            Some(low as f64),
            MetricFormat::Integer,
        ),
    ];
    if context > 0 {
        tile.metrics.push(TileMetric::measured(
            "context",
            catalog_key!("view.dashboard.findings.metric.context"),
            Some(context as f64),
            MetricFormat::Integer,
        ));
    }
    if stopped > 0 {
        tile.metrics.push(TileMetric::measured(
            "stopped",
            catalog_key!("view.dashboard.findings.metric.stopped"),
            Some(stopped as f64),
            MetricFormat::Integer,
        ));
        let behind = summary.stopped;
        let one = behind.statements + behind.unnamed == 1;
        let count_str = format::digits(stopped.to_string());
        tile.detail = Some(match (one, behind.by_first_scan) {
            (true, true) => t!("view.dashboard.findings.stopped.one_by_first_scan", n = stopped, count = count_str),
            (false, true) => t!("view.dashboard.findings.stopped.many_by_first_scan", n = stopped, count = count_str),
            (true, false) => t!("view.dashboard.findings.stopped.one", n = stopped, count = count_str),
            (false, false) => t!("view.dashboard.findings.stopped.many", n = stopped, count = count_str),
        });
    }
    tile.items = top
        .iter()
        .map(|f| {
            let mut item = TileItem::new(ItemKind::Finding, f.id.as_str(), f.recorded_title().to_string());
            item.value = Some(f.recorded_impact().to_string());
            item.share = f.impact.db_time_share;
            item.status = Some(severity_status(f.severity));
            item.finding_id = Some(f.id.to_string());
            item
        })
        .collect();
    tile
}

#[cfg(test)]
mod tests;
