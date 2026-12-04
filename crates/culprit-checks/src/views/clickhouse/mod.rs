//! ClickHouse report views.

pub(super) use crate::views::dashboard::{family_in, severity_status, worst_finding};
pub(super) use culprit_core::{
    DashboardSignalSlot, Report, SnapshotDraft as Snapshot, Tile, TileKey, TileStatus, format, t,
};

pub(crate) mod current_request_work;
pub(crate) mod dashboard;
