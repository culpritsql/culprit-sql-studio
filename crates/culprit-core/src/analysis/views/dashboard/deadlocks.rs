//! Core adapter for the dashboard's deadlocks tile.

use culprit_checks::views::dashboard::deadlocks::{DeadlocksTileInput, deadlocks as portable_deadlocks};
use culprit_model::Profile;

use super::{DashboardFindings, signal_tiles::collector_note};
use crate::SnapshotDraft as Snapshot;
use culprit_model::reports::dashboard::Tile;

pub(super) fn deadlocks(
    s: &Snapshot,
    findings: &DashboardFindings<'_>,
    profile: &Profile,
    refused: &dyn Fn(culprit_model::Ability) -> culprit_model::error::Error,
) -> Tile {
    portable_deadlocks(DeadlocksTileInput {
        deadlocks: s.deadlocks.as_ref(),
        server: &s.server,
        taken_at: &s.taken_at,
        profile,
        collector_note: collector_note(s, &[culprit_model::coverage::sources::DEADLOCKS]),
        findings,
        refused,
    })
}
