//! Portable top-queries dashboard tile.

use culprit_check_kit::statement_handle::query_handle;
use culprit_model::{
    catalog_key, format, t,
    workload::{QueryStat, ScanSpan, Workload},
};

use super::{
    ItemKindOutput, MetricFormat, TileItemOutput, TileKeyOutput, TileMetricOutput, TileOutput, TileStatusOutput,
    no_workload,
};

pub struct TopQueryCandidate<'a, P, C, V, W, T> {
    pub query: &'a QueryStat<P, C, V, W, T>,
    pub is_history: bool,
    pub stopped: bool,
    pub ran_once: bool,
}

pub fn top_queries<P, C, V, W, T>(
    workload: Option<&Workload<P, C, V, W, T>>,
    mut candidates: Vec<TopQueryCandidate<'_, P, C, V, W, T>>,
) -> TileOutput {
    let Some(w) = workload else {
        return no_workload(TileKeyOutput::TopQueries, t!("view.dashboard.no_workload.top_queries"));
    };
    let total = w.total_time_ms;
    let share = |q: &QueryStat<P, C, V, W, T>| w.statement_share(q).min(1.0);
    candidates.retain(|c| c.query.total_time_ms > 0.0);
    candidates.sort_by(|a, b| a.is_history.cmp(&b.is_history).then(share(b.query).total_cmp(&share(a.query))));
    if candidates.is_empty() || total <= 0.0 {
        let mut tile = TileOutput::new(
            TileKeyOutput::TopQueries,
            TileStatusOutput::Info,
            t!("view.dashboard.top_queries.none", window = w.window_phrase()),
        );
        tile.detail = Some(t!(
            "view.dashboard.top_queries.recorded",
            source = w.source_name(),
            count = format::count(w.query_count)
        ));
        return tile;
    }
    let top = &candidates[..candidates.len().min(5)];
    let first = share(top[0].query);
    let three: f64 = top.iter().take(3).map(|c| share(c.query)).sum();
    let five: f64 = top.iter().map(|c| share(c.query)).sum();
    let takeaway = if first >= 0.3 {
        t!("view.dashboard.top_queries.one", share = format::percent(first), query = query_handle(top[0].query))
    } else if three >= 0.6 && top.len() >= 3 {
        t!("view.dashboard.top_queries.three", share = format::percent(three))
    } else if top.len() >= 5 {
        t!("view.dashboard.top_queries.spread", share = format::percent(five))
    } else {
        t!(
            "view.dashboard.top_queries.few",
            n = top.len(),
            count = top.len().to_string(),
            share = format::percent(five)
        )
    };
    let mut tile = TileOutput::new(TileKeyOutput::TopQueries, TileStatusOutput::Info, takeaway);
    let stopped = top.iter().filter(|c| c.stopped).count();
    let scans: Option<Vec<ScanSpan>> = top.iter().map(|c| w.scans_of(c.query)).collect();
    let over = scans.and_then(|spans| spans.into_iter().max_by(|a, b| a.hours.total_cmp(&b.hours)));
    let (n, count) = (w.query_count as usize, (w.query_count as usize).to_string());
    let mut detail = vec![match over {
        Some(scans) => t!(
            "view.dashboard.top_queries.tracked_over_scans",
            n = n,
            count = count,
            window = w.window_phrase(),
            scans = scans.phrase()
        ),
        None => t!("view.dashboard.top_queries.tracked", n = n, count = count, window = w.window_phrase()),
    }];
    match stopped {
        0 => {}
        n if n == top.len() => detail.push(t!("view.dashboard.top_queries.all_stopped")),
        n => detail.push(t!("view.dashboard.top_queries.some_stopped", n = n, count = n.to_string())),
    }
    tile.detail = Some(detail.join(" "));
    tile.metrics = vec![
        TileMetricOutput::measured(
            "top-share",
            catalog_key!("view.dashboard.top_queries.metric.top"),
            Some(first),
            MetricFormat::Percent,
        ),
        TileMetricOutput::measured(
            "top5-share",
            catalog_key!("view.dashboard.top_queries.metric.top_five"),
            Some(five.min(1.0)),
            MetricFormat::Percent,
        ),
        TileMetricOutput::measured(
            "queries",
            catalog_key!("view.dashboard.metric.queries"),
            Some(w.query_count),
            MetricFormat::Count,
        ),
    ];
    tile.items = top
        .iter()
        .map(|c| {
            let q = c.query;
            let label = if c.ran_once {
                t!("view.dashboard.top_queries.ran_once", query = query_handle(q))
            } else if c.stopped {
                t!("view.dashboard.top_queries.stopped", query = query_handle(q))
            } else {
                query_handle(q)
            };
            let mut item = TileItemOutput::new(ItemKindOutput::Query, q.id.clone(), label);
            item.value = Some(format::percent(share(q)));
            item.share = Some(share(q));
            item.query_id = Some(q.id.clone());
            item
        })
        .collect();
    tile
}
