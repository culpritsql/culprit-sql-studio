use culprit_clickhouse_knowledge::evidence::{ClickHouseDiskSpace, ClickHouseObservation};

use super::{draft, fixture};
use crate::{SnapshotDraft, facts::clickhouse::scan_observation};

/// A node whose only local disk is 95% full.
pub(super) fn on_a_full_disk() -> SnapshotDraft {
    let disk = ClickHouseObservation::DiskSpace(ClickHouseDiskSpace {
        node: "node-a".into(),
        database: "sales".into(),
        observed_us: 1_577_880_000_500_000,
        disk: "default".into(),
        available_bytes: 5 << 30,
        total_bytes: 100 << 30,
    });
    let mut scan = draft(fixture(&culprit_clickhouse_portable::PROFILE), &[disk.source_name()]);
    scan.observations.push(scan_observation(disk));
    scan
}
