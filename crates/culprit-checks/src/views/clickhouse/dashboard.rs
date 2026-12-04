//! Lift the ClickHouse knowledge contribution to the shared dashboard tile.
use super::*;
use culprit_clickhouse_knowledge::health::{self, DashboardStatus, DashboardTile};
use culprit_clickhouse_knowledge::reads::source_id::CLICKHOUSE_REPLICAS;

fn tile(key: TileKey, contribution: DashboardTile) -> Tile {
    let status = match contribution.status {
        DashboardStatus::Bad => TileStatus::Bad,
        DashboardStatus::Watch => TileStatus::Watch,
        DashboardStatus::Info => TileStatus::Info,
        DashboardStatus::Unavailable => TileStatus::Unavailable,
    };
    let mut tile = Tile::new(key, status, contribution.headline);
    tile.detail = contribution.detail;
    tile
}

pub(crate) fn health(report: &Report) -> Tile {
    let worst = worst_finding(report, DashboardSignalSlot::ClickHouseHealth)
        .map(|finding| (finding.severity, finding.title.as_str()));
    tile(
        TileKey::Health,
        health::dashboard_health(worst, |source| report.snapshot.source_outcome(source).map(|outcome| outcome.state)),
    )
}

pub(crate) fn replication(snapshot: &Snapshot, profile: &culprit_core::Profile) -> Tile {
    let points: Vec<_> = culprit_core::facts::clickhouse::observations(snapshot).cloned().collect();
    let contribution = health::dashboard_replication(
        &points,
        snapshot.source_outcome(CLICKHOUSE_REPLICAS),
        family_in(&snapshot.base().fields().server, profile),
    );
    tile(TileKey::Replication, contribution)
}
