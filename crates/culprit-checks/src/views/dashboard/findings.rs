//! Portable findings dashboard tile.

use culprit_model::{Severity, catalog_key, finding::Finding, format, t};

use super::{
    ItemKindOutput, MetricFormat, TileItemOutput, TileKeyOutput, TileMetricOutput, TileOutput, TileStatusOutput,
    severity_status,
};
use crate::summary::Stopped;

pub struct FindingsTileInput<'a, F> {
    pub findings: &'a [&'a Finding<F>],
    pub window_phrase: Option<String>,
    pub touched_share: f64,
    pub top_cost: Option<String>,
    pub stopped_by_first_scan: bool,
}

pub fn findings<F>(input: FindingsTileInput<'_, F>) -> TileOutput {
    let active: Vec<&Finding<F>> = input.findings.iter().copied().filter(|f| f.is_actionable()).collect();
    let count = |sev: Severity| active.iter().filter(|f| f.severity == sev).count();
    let (high, medium, low) = (count(Severity::High), count(Severity::Medium), count(Severity::Low));
    let stopped = input.findings.iter().filter(|f| f.inactive).count();
    let context = input.findings.iter().filter(|f| !f.inactive && !f.is_actionable()).count();
    let status = if high > 0 {
        TileStatusOutput::Bad
    } else if medium > 0 {
        TileStatusOutput::Watch
    } else if low > 0 {
        TileStatusOutput::Info
    } else {
        TileStatusOutput::Good
    };
    let top: Vec<&Finding<F>> = active.iter().take(3).copied().collect();
    let touched = input.touched_share;
    let (n, count_str) = (active.len(), active.len().to_string());
    let takeaway = if active.is_empty() {
        match &input.window_phrase {
            Some(span) => t!("view.dashboard.findings.nothing_over", span = span),
            None => t!("view.dashboard.findings.nothing"),
        }
    } else if let Some(cost) = input.top_cost.filter(|_| touched >= 0.05) {
        t!("view.dashboard.findings.top_cost", n = n, count = &count_str, cost = cost)
    } else if touched >= 0.05 && top.len() == 1 {
        t!("view.dashboard.findings.top_one_share", n = n, count = &count_str, share = format::percent(touched))
    } else if touched >= 0.05 {
        t!(
            "view.dashboard.findings.top_share",
            n = n,
            count = &count_str,
            top = top.len().to_string(),
            share = format::percent(touched)
        )
    } else if high > 0 {
        t!("view.dashboard.findings.high", n = n, count = &count_str, high = high.to_string())
    } else {
        t!("view.dashboard.findings.none_high", n = n, count = &count_str)
    };
    let mut tile = TileOutput::new(TileKeyOutput::Findings, status, takeaway);
    tile.metrics = vec![
        TileMetricOutput::measured(
            "high",
            catalog_key!("view.dashboard.findings.metric.high"),
            Some(high as f64),
            MetricFormat::Integer,
        ),
        TileMetricOutput::measured(
            "medium",
            catalog_key!("view.dashboard.findings.metric.medium"),
            Some(medium as f64),
            MetricFormat::Integer,
        ),
        TileMetricOutput::measured(
            "low",
            catalog_key!("view.dashboard.findings.metric.low"),
            Some(low as f64),
            MetricFormat::Integer,
        ),
    ];
    if context > 0 {
        tile.metrics.push(TileMetricOutput::measured(
            "context",
            catalog_key!("view.dashboard.findings.metric.context"),
            Some(context as f64),
            MetricFormat::Integer,
        ));
    }
    if stopped > 0 {
        tile.metrics.push(TileMetricOutput::measured(
            "stopped",
            catalog_key!("view.dashboard.findings.metric.stopped"),
            Some(stopped as f64),
            MetricFormat::Integer,
        ));
        let behind = Stopped::of(input.findings.iter().copied());
        let one = behind.statements + behind.unnamed == 1;
        let count_str = stopped.to_string();
        tile.detail = Some(match (one, input.stopped_by_first_scan) {
            (true, true) => t!("view.dashboard.findings.stopped.one_by_first_scan", n = stopped, count = count_str),
            (false, true) => t!("view.dashboard.findings.stopped.many_by_first_scan", n = stopped, count = count_str),
            (true, false) => t!("view.dashboard.findings.stopped.one", n = stopped, count = count_str),
            (false, false) => t!("view.dashboard.findings.stopped.many", n = stopped, count = count_str),
        });
    }
    tile.items = top
        .iter()
        .map(|f| {
            let mut item = TileItemOutput::new(ItemKindOutput::Finding, f.id.as_str(), f.title.clone());
            item.value = Some(f.impact.label.clone());
            item.share = f.impact.db_time_share;
            item.status = Some(severity_status(f.severity));
            item.finding_id = Some(f.id.to_string());
            item
        })
        .collect();
    tile
}
