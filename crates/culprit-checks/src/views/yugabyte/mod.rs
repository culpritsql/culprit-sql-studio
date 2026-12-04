//! YugabyteDB report views.

use std::collections::BTreeMap;

use culprit_core::waits::{category_info_in, category_key};
use culprit_core::{
    ActivityCategory, ActivityQuery, ActivityReport, ItemKind, Report, SnapshotDraft as Snapshot, Tile, TileItem,
    TileKey, TileMetric, TileStatus,
};
use culprit_model::t;

pub(crate) mod commit_pipeline;
pub(crate) mod maintenance_progress;

const MAX_ACTIVITY_QUERIES: usize = 12;

pub(crate) fn node_resources_health_tile(report: &Report) -> Option<Tile> {
    let s = &report.snapshot;
    let resources = culprit_core::facts::yugabyte::node_resources(s)?;
    let available = resources.nodes.iter().filter(|n| n.available).count();
    let mut tile = Tile::new(
        TileKey::Health,
        if available > 0 { TileStatus::Info } else { TileStatus::Unavailable },
        if available > 0 {
            t!("view.dashboard.health.nodes", n = available, count = available.to_string())
        } else {
            t!("view.dashboard.health.no_nodes")
        },
    );
    let mut detail = vec![t!(
        "view.dashboard.health.nodes_observed",
        source = &resources.source,
        from = &resources.observed_from,
        until = &resources.observed_until
    )];
    if resources.partial {
        detail.push(t!("view.dashboard.partial_read"));
    }
    detail.push(t!("view.dashboard.health.nodes_scope"));
    tile.detail = Some(detail.join(" "));
    tile.metrics.push(TileMetric::new(
        "available-nodes",
        &t!("view.dashboard.health.metric.nodes_available"),
        Some(available as f64),
        available.to_string(),
    ));
    tile.metrics.push(TileMetric::new(
        "expected-nodes",
        &t!("view.dashboard.health.metric.nodes_expected"),
        resources.nodes_expected.map(|n| n as f64),
        resources.nodes_expected.map_or_else(|| t!("view.dashboard.unknown"), |n| n.to_string()),
    ));
    Some(tile)
}

pub(crate) fn termination_history_tile(s: &Snapshot) -> Option<Tile> {
    let history = culprit_core::facts::yugabyte::termination_history(s)?;
    let count = history.events.len();
    let mut tile = Tile::new(
        TileKey::Failures,
        TileStatus::Info,
        if count == 0 {
            t!("view.dashboard.failures.terminations_none")
        } else {
            t!("view.dashboard.failures.terminations", n = count, count = count.to_string())
        },
    );
    tile.title = t!("view.dashboard.failures.terminations_title");
    let mut detail = vec![t!(
        "view.dashboard.failures.terminations_period",
        source = &history.source,
        start = &history.requested_start,
        end = &history.requested_end,
        visibility = &history.visibility
    )];
    if history.partial {
        detail.push(t!("view.dashboard.partial_read"));
    }
    detail.push(t!("view.dashboard.failures.terminations_scope"));
    tile.detail = Some(detail.join(" "));
    tile.metrics.push(TileMetric::new(
        "records",
        &t!("view.dashboard.failures.metric.retained"),
        Some(count as f64),
        count.to_string(),
    ));
    tile.items = history
        .events
        .iter()
        .take(4)
        .enumerate()
        .map(|(i, e)| {
            let mut item = TileItem::new(ItemKind::Signal, i.to_string(), e.reason.label());
            item.value = Some(e.ended_at.clone());
            item
        })
        .collect();
    Some(tile)
}

pub(crate) fn activity(snapshot: &Snapshot, profile: &culprit_core::Profile) -> Option<ActivityReport> {
    let history = culprit_core::facts::yugabyte::activity_history(snapshot)?;
    let mut period = history.period.clone();
    let mut categories = BTreeMap::<String, ActivityCategory>::new();
    let mut total = 0.0;
    let mut observations = 0.0;
    let names: BTreeMap<_, String> = snapshot
        .queries()
        .iter()
        .map(|q| {
            (
                q.id.as_str(),
                q.text
                    .split_whitespace()
                    .flat_map(|w| w.chars().chain(std::iter::once(' ')))
                    .take(200)
                    .collect::<String>()
                    .trim_end()
                    .into(),
            )
        })
        .collect();
    for event in history.events.iter().take(10_000) {
        if !event.weighted_observations.is_finite()
            || event.weighted_observations <= 0.0
            || !event.observations.is_finite()
            || event.observations <= 0.0
            || !(total + event.weighted_observations).is_finite()
            || !(observations + event.observations).is_finite()
        {
            period.partial = true;
            continue;
        }
        let key = category_key(&event.category);
        let category = categories.entry(key.into()).or_insert_with(|| ActivityCategory {
            key: key.into(),
            label: category_info_in(key, profile).0,
            observations: 0.0,
            weighted_observations: 0.0,
            share: 0.0,
            events: vec![],
            queries: vec![],
        });
        category.observations += event.observations;
        category.weighted_observations += event.weighted_observations;
        category.events.push(event.clone());
        observations += event.observations;
        total += event.weighted_observations;
    }
    period.partial |= history.events.len() > 10_000;
    period.observations = observations;
    period.weighted_observations = total;
    let mut categories: Vec<_> = categories.into_values().collect();
    for category in &mut categories {
        category.share = category.weighted_observations / total;
        category.events.sort_by(|a, b| b.weighted_observations.total_cmp(&a.weighted_observations));
        let mut queries = BTreeMap::<String, ActivityQuery>::new();
        for event in &category.events {
            let Some(id) = &event.query_id else { continue };
            let query = queries.entry(id.clone()).or_insert_with(|| ActivityQuery {
                id: id.clone(),
                text: names.get(id.as_str()).cloned(),
                observations: 0.0,
                weighted_observations: 0.0,
                share_of_category: 0.0,
            });
            query.observations += event.observations;
            query.weighted_observations += event.weighted_observations;
        }
        category.queries = queries.into_values().collect();
        category.queries.sort_by(|a, b| b.weighted_observations.total_cmp(&a.weighted_observations));
        category.queries.truncate(MAX_ACTIVITY_QUERIES);
        for query in &mut category.queries {
            query.share_of_category = query.weighted_observations / category.weighted_observations;
        }
    }
    categories.sort_by(|a, b| b.weighted_observations.total_cmp(&a.weighted_observations));
    Some(ActivityReport { period, categories })
}
