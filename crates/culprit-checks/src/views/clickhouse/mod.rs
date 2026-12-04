//! ClickHouse report views.

pub(super) use crate::views::dashboard::{family_in, worst_finding};
pub(super) use culprit_core::{DashboardSignalSlot, Report, SnapshotDraft as Snapshot, Tile, TileKey, TileStatus};

pub(crate) mod current_request_work;
pub(crate) mod dashboard;
