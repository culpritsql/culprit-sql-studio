//! Portable top-queries dashboard tile.

use culprit_check_kit::{evidence::ran_once, statement_handle::query_handle};
use culprit_model::{catalog_key, format, t};

use super::{evidence::DashboardQueries, no_workload};
use culprit_model::reports::dashboard::{ItemKind, MetricFormat, Tile, TileItem, TileKey, TileMetric, TileStatus};

pub fn top_queries<P, C, V, W>(queries: &DashboardQueries<'_, P, C, V, W>) -> Tile {
    let Some(w) = queries.workload else {
        return no_workload(TileKey::TopQueries, t!("view.dashboard.no_workload.top_queries"));
    };
    let mut candidates: Vec<_> = queries.rows.iter().filter(|row| row.query.total_time_ms > 0.0).collect();
    candidates.sort_by(|a, b| a.is_history.cmp(&b.is_history).then(b.share.total_cmp(&a.share)));
    if candidates.is_empty() || w.total_time_ms <= 0.0 {
        let mut tile = Tile::new(
            TileKey::TopQueries,
            TileStatus::Info,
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
    let first = top[0].share;
    let three: f64 = top.iter().take(3).map(|c| c.share).sum();
    let five: f64 = top.iter().map(|c| c.share).sum();
    let takeaway = if first >= 0.3 {
        t!(
            "view.dashboard.top_queries.one",
            share = format::percent(first),
            query = query_handle(top[0].query, queries.grammar)
        )
    } else if three >= 0.6 && top.len() >= 3 {
        t!("view.dashboard.top_queries.three", share = format::percent(three))
    } else if top.len() >= 5 {
        t!("view.dashboard.top_queries.spread", share = format::percent(five))
    } else {
        t!(
            "view.dashboard.top_queries.few",
            n = top.len(),
            count = format::digits(top.len().to_string()),
            share = format::percent(five)
        )
    };
    let mut tile = Tile::new(TileKey::TopQueries, TileStatus::Info, takeaway);
    let stopped = top.iter().filter(|c| c.is_history && !ran_once(c.query)).count();
    let over = crate::summary::findings::longest_scan_span(w, top.iter().map(|c| c.query));
    let n = w.query_count as usize;
    let count = format::digits(n.to_string());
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
        n => detail.push(t!("view.dashboard.top_queries.some_stopped", n = n, count = format::digits(n.to_string()))),
    }
    tile.detail = Some(detail.join(" "));
    tile.metrics = vec![
        TileMetric::measured(
            "top-share",
            catalog_key!("view.dashboard.top_queries.metric.top"),
            Some(first),
            MetricFormat::Percent,
        ),
        TileMetric::measured(
            "top5-share",
            catalog_key!("view.dashboard.top_queries.metric.top_five"),
            Some(five.min(1.0)),
            MetricFormat::Percent,
        ),
        TileMetric::measured(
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
            let label = if ran_once(q) {
                t!("view.dashboard.top_queries.ran_once", query = query_handle(q, queries.grammar))
            } else if c.is_history {
                t!("view.dashboard.top_queries.stopped", query = query_handle(q, queries.grammar))
            } else {
                query_handle(q, queries.grammar)
            };
            let mut item = TileItem::new(ItemKind::Query, q.id.clone(), label).named("query");
            item.value = Some(format::percent(c.share));
            item.share = Some(c.share);
            item.query_id = Some(q.id.clone());
            item
        })
        .collect();
    tile
}

#[cfg(test)]
mod tests;
