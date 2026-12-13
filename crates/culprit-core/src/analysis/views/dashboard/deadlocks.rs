//! Core adapter for the dashboard's deadlocks tile.

use culprit_checks::views::dashboard::deadlocks::{DeadlocksTileInput, deadlocks as portable_deadlocks};
use culprit_model::Profile;
use culprit_model::finding::DashboardSignalSlot;

use super::{Report, signal_tiles::collector_note};
use culprit_model::reports::dashboard::Tile;

pub(super) fn deadlocks(
    report: &Report,
    profile: &Profile,
    refused: &dyn Fn(culprit_model::Ability) -> culprit_model::error::Error,
) -> Tile {
    let s = &report.snapshot;
    let finding_id = report
        .findings
        .iter()
        .find(|f| f.facts.signal_slot == Some(DashboardSignalSlot::Deadlocks))
        .map(|f| f.id.as_str());
    let max_actionable_severity = report
        .findings
        .iter()
        .filter(|f| f.facts.signal_slot == Some(DashboardSignalSlot::Deadlocks) && f.is_actionable())
        .map(|f| f.severity)
        .max();
    portable_deadlocks(DeadlocksTileInput {
        deadlocks: s.deadlocks.as_ref(),
        server: &s.server,
        taken_at: &s.taken_at,
        profile,
        collector_note: collector_note(s, &[culprit_model::coverage::sources::DEADLOCKS]),
        finding_id,
        max_actionable_severity,
        refused,
    })
}
