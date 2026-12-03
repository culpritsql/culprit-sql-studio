//! Dashboard evidence from the ClickHouse operational sources.
use super::*;

/// A native verdict can establish a condition even when another source is missing.
pub(crate) fn health(report: &Report) -> Tile {
    use culprit_core::{SourceState, telemetry::CLICKHOUSE_INCIDENT_SOURCES};
    let snapshot = &report.snapshot;
    let complete = CLICKHOUSE_INCIDENT_SOURCES
        .iter()
        .filter(|name| {
            snapshot
                .source_outcome(name)
                .is_some_and(|source| matches!(source.state, SourceState::Collected | SourceState::Empty))
        })
        .count();
    let (status, headline) = if let Some(finding) = worst_finding(report, DashboardSignalSlot::ClickHouseHealth) {
        (severity_status(finding.severity), finding.title.clone())
    } else if complete == CLICKHOUSE_INCIDENT_SOURCES.len() {
        (TileStatus::Info, t!("provider.clickhouse.health_observed"))
    } else {
        (TileStatus::Unavailable, t!("provider.clickhouse.health_partial"))
    };
    let mut tile = Tile::new(TileKey::Health, status, headline);
    tile.detail = Some(t!(
        "provider.clickhouse.health_coverage",
        sources = format::count(complete as f64),
        total = format::count(CLICKHOUSE_INCIDENT_SOURCES.len() as f64)
    ));
    tile
}

pub(crate) fn replication(snapshot: &Snapshot, profile: &culprit_core::Profile) -> Tile {
    use culprit_core::{SourceState, telemetry::ClickHouseObservation};
    let outcome = snapshot.source_outcome("system.replicas");
    let mut count = 0;
    let mut affected = 0;
    let mut queued = 0u64;
    for point in culprit_core::facts::clickhouse::observations(snapshot) {
        if let ClickHouseObservation::Replica(replica) = point {
            count += 1;
            affected += usize::from(point.incident().is_some());
            queued = queued.saturating_add(replica.queue_size);
        }
    }
    let (status, message) = if affected > 0 {
        (TileStatus::Watch, t!("provider.clickhouse.replication.faults", affected = format::count(affected as f64)))
    } else if !outcome.is_some_and(|o| matches!(o.state, SourceState::Empty | SourceState::Collected)) {
        (
            TileStatus::Unavailable,
            t!("view.dashboard.replication.unreadable", family = family_in(&snapshot.server, profile)),
        )
    } else if count == 0 {
        (TileStatus::Info, t!("provider.clickhouse.replication.empty"))
    } else {
        (
            TileStatus::Info,
            t!(
                "provider.clickhouse.replication.observed",
                replicas = format::count(count as f64),
                queued = format::count(queued as f64)
            ),
        )
    };
    let mut tile = Tile::new(TileKey::Replication, status, message);
    tile.detail = outcome.and_then(|outcome| outcome.reason.as_ref()).map(ToString::to_string);
    tile
}
