use super::{DashboardSignalSlot, Profile, Report, Tile, TileKey, TileStatus, family_in, worst_finding};
use culprit_clickhouse_knowledge::{health, reads::source_id::CLICKHOUSE_REPLICAS};

pub(crate) fn tiles(report: &Report, profile: &Profile) -> (Tile, Tile) {
    let snapshot = &report.snapshot;
    let worst = worst_finding(report, DashboardSignalSlot::ColumnarHealth)
        .map(|finding| (finding.severity, finding.title.as_str()));
    let health = health::dashboard_health(worst, |source| snapshot.source_outcome(source).map(|state| state.state));
    let replication = health::dashboard_replication(
        snapshot.clickhouse_observations(),
        snapshot.source_outcome(CLICKHOUSE_REPLICAS),
        family_in(&snapshot.server, profile),
    );
    (tile(TileKey::Health, health), tile(TileKey::Replication, replication))
}

fn tile(key: TileKey, contribution: health::DashboardTile) -> Tile {
    let status = match contribution.status {
        health::DashboardStatus::Bad => TileStatus::Bad,
        health::DashboardStatus::Watch => TileStatus::Watch,
        health::DashboardStatus::Info => TileStatus::Info,
        health::DashboardStatus::Unavailable => TileStatus::Unavailable,
    };
    let mut tile = Tile::new(key, status, contribution.headline);
    tile.detail = contribution.detail;
    tile
}
