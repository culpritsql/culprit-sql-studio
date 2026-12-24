//! Portable deadlocks dashboard tile.

use std::collections::BTreeMap;

use culprit_model::{
    Ability, EngineAccess, ServerInfo, catalog_key,
    deadlock::{Deadlock, DeadlockPattern, DeadlockReport},
    finding::DashboardSignalSlot,
    format, t,
};

use super::{evidence::DashboardFindings, family_in, severity_status};
use culprit_model::reports::dashboard::{
    ItemKind, MetricFormat, Tile, TileItem, TileKey, TileMetric, TileStatus, last,
};

pub(super) struct DeadlocksTileInput<'a> {
    pub deadlocks: Option<&'a DeadlockReport>,
    pub server: &'a ServerInfo,
    pub taken_at: &'a str,
    pub access: EngineAccess,
    pub collector_note: Option<String>,
    pub findings: &'a DashboardFindings<'a>,
}

pub(super) fn deadlocks(input: DeadlocksTileInput<'_>) -> Tile {
    let finding_id = input.findings.slot(DashboardSignalSlot::Deadlocks).first().map(|finding| finding.id);
    let max_actionable_severity = input.findings.worst(DashboardSignalSlot::Deadlocks).map(|finding| finding.severity);
    let profile = input.access.profile();
    let family = family_in(input.server, profile);
    let Some(d) = input.deadlocks else {
        if profile.abilities().sessions && !profile.abilities().deadlocks {
            let mut tile =
                Tile::new(TileKey::Deadlocks, TileStatus::Unavailable, t!("view.dashboard.deadlocks.unavailable"));
            let refusal = input.access.refused(Ability::Deadlocks);
            tile.detail = Some(match refusal.hint {
                Some(hint) => [refusal.message, hint].join(" "),
                None => refusal.message,
            });
            return tile;
        }
        let engine = profile.label().to_string();
        let headline = if profile.abilities().sessions {
            t!("view.dashboard.deadlocks.not_read")
        } else {
            t!("view.dashboard.deadlocks.serverless", engine = &engine)
        };
        let mut tile = Tile::new(TileKey::Deadlocks, TileStatus::Unavailable, headline);
        tile.detail = Some(match input.collector_note {
            Some(note) => note,
            None if !profile.abilities().sessions => t!("view.dashboard.deadlocks.serverless_detail", engine = &engine),
            None => t!("view.dashboard.deadlocks.scan_again"),
        });
        return tile;
    };
    if !d.has_database_scope() {
        let mut tile = Tile::new(TileKey::Deadlocks, TileStatus::Unavailable, t!("evidence.deadlocks.database_scope"));
        tile.detail = d.note.as_ref().map(ToString::to_string);
        return tile;
    }
    let here: Vec<&Deadlock> = d.deadlocks.iter().collect();
    let graph_detail = || {
        if d.recent_only {
            Some(crate::deadlocks::limited_history_note(d.note.as_ref()))
        } else {
            d.note
                .as_ref()
                .map(ToString::to_string)
                .or_else(|| Some(t!("view.dashboard.deadlocks.read_from", source = &d.source)))
        }
    };
    // Only a dated deadlock belongs to the recent window; undated snapshots are reported as informational.
    let dated = here.iter().filter(|dl| dl.at.is_some()).count();
    if !here.is_empty() && dated == 0 {
        let mut tile = Tile::new(TileKey::Deadlocks, TileStatus::Info, t!("view.dashboard.deadlocks.undated"));
        tile.detail = graph_detail();
        tile.metrics = vec![TileMetric::measured(
            "count",
            catalog_key!("view.dashboard.deadlocks.metric.undated"),
            Some(here.len() as f64),
            MetricFormat::Integer,
        )];
        return tile;
    }
    if !here.is_empty() {
        // Same pattern on the same tables is the same problem.
        let mut groups: BTreeMap<(DeadlockPattern, String), Vec<&Deadlock>> = BTreeMap::new();
        for dl in here.iter().filter(|dl| dl.at.is_some()) {
            groups.entry((dl.pattern, dl.objects.join(", "))).or_default().push(dl);
        }
        let mut groups: Vec<((DeadlockPattern, String), Vec<&Deadlock>)> = groups.into_iter().collect();
        groups.sort_by_key(|g| std::cmp::Reverse(g.1.len()));
        let n = dated;
        let ((pattern, objects), biggest) = &groups[0];
        let pattern = pattern.label();
        let (count, same) = (format::digits(n.to_string()), format::digits(biggest.len().to_string()));
        let when = last(d.since_hours);
        let takeaway = match (n, objects.is_empty()) {
            (1, true) => t!("view.dashboard.deadlocks.one", when = &when, pattern = &pattern),
            (1, false) => t!("view.dashboard.deadlocks.one_on", when = &when, pattern = &pattern, objects = objects),
            _ if biggest.len() == n && objects.is_empty() => {
                t!("view.dashboard.deadlocks.all", count = &count, when = &when, pattern = &pattern)
            }
            _ if biggest.len() == n => t!(
                "view.dashboard.deadlocks.all_on",
                count = &count,
                when = &when,
                pattern = &pattern,
                objects = objects
            ),
            _ if groups.len() == n => t!("view.dashboard.deadlocks.each_different", count = &count, when = &when),
            (_, true) => {
                t!("view.dashboard.deadlocks.some", count = &count, when = &when, same = &same, pattern = &pattern)
            }
            (_, false) => t!(
                "view.dashboard.deadlocks.some_on",
                count = &count,
                when = &when,
                same = &same,
                pattern = &pattern,
                objects = objects
            ),
        };
        let status = max_actionable_severity.map(severity_status).unwrap_or(TileStatus::Info);
        let mut tile = Tile::new(TileKey::Deadlocks, status, takeaway);
        tile.detail = graph_detail();
        tile.metrics = vec![TileMetric::measured(
            "count",
            catalog_key!("view.dashboard.deadlocks.metric.count"),
            Some(n as f64),
            MetricFormat::Integer,
        )];
        tile.items = groups
            .iter()
            .take(3)
            .map(|((pattern, objects), list)| {
                let label = if objects.is_empty() {
                    pattern.leading_label()
                } else {
                    t!("view.dashboard.deadlocks.item_on", pattern = pattern.leading_label(), objects = objects)
                };
                let mut item = TileItem::new(ItemKind::Deadlock, list[0].id.clone(), label);
                item.value =
                    Some(t!("view.dashboard.deadlocks.occurrences", count = format::digits(list.len().to_string())));
                item.at = list.iter().max_by_key(|dl| dl.occurred_at()).and_then(|dl| dl.at.clone());
                item.status = Some(TileStatus::Watch);
                item.finding_id = finding_id.map(ToString::to_string);
                item
            })
            .collect();
        return tile;
    }
    if let Some(counted) = d.counted {
        let since = d.counted_since.as_deref().and_then(|from| format::age_between(from, input.taken_at));
        let count = format::count(counted);
        let mut tile = if counted > 0.0 {
            Tile::new(
                TileKey::Deadlocks,
                max_actionable_severity.map(severity_status).unwrap_or(TileStatus::Info),
                match &since {
                    Some(age) => t!(
                        "view.dashboard.deadlocks.counted_since",
                        n = counted,
                        family = family,
                        count = &count,
                        age = age
                    ),
                    None => t!("view.dashboard.deadlocks.counted", n = counted, family = family, count = &count),
                },
            )
        } else {
            Tile::new(
                TileKey::Deadlocks,
                TileStatus::Good,
                match &since {
                    Some(age) => t!("view.dashboard.deadlocks.none_counted_since", age = age),
                    None => t!("view.dashboard.deadlocks.none_counted"),
                },
            )
        };
        tile.detail = d.note.as_ref().map(ToString::to_string);
        tile.metrics = vec![TileMetric::measured(
            "counted",
            catalog_key!("view.dashboard.deadlocks.metric.counted"),
            Some(counted),
            MetricFormat::Count,
        )];
        return tile;
    }
    if d.recent_only {
        let mut tile = Tile::new(TileKey::Deadlocks, TileStatus::Info, t!("evidence.deadlocks.none_retained"));
        tile.detail = graph_detail();
        return tile;
    }
    let mut tile = Tile::new(
        TileKey::Deadlocks,
        TileStatus::Good,
        t!("view.dashboard.deadlocks.none", when = last(d.since_hours)),
    );
    tile.detail = d.note.as_ref().map(ToString::to_string);
    tile.metrics = vec![TileMetric::measured(
        "count",
        catalog_key!("view.dashboard.deadlocks.metric.count"),
        Some(0.0),
        MetricFormat::Integer,
    )];
    tile
}

#[cfg(test)]
mod tests;
