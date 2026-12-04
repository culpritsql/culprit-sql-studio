//! ClickHouse report views.

pub(super) use crate::views::dashboard::{family_in, worst_finding};
pub(super) use culprit_core::{Report, SnapshotDraft as Snapshot, Tile, TileKey, TileStatus};
pub(super) use culprit_model::finding::DashboardSignalSlot;

pub(crate) mod current_request_work;
pub(crate) mod dashboard;
