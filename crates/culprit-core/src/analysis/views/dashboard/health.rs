//! Core adapter for the dashboard's health tile (handles Yugabyte node resources before portable health).

use culprit_checks::views::dashboard::health::{
    HealthTileInput, OldestTransactionInput, attach_operational, health as portable_health,
};
use culprit_model::Profile;
use culprit_model::reports::dashboard::Tile;

use super::{DashboardFindings, Snapshot, signal_tiles::collector_note};

pub(super) fn health(s: &Snapshot, findings: &DashboardFindings<'_>, profile: &Profile) -> Tile {
    if s.pressure.as_ref().is_none_or(|p| p.signals.is_empty())
        && let Some(tile) = culprit_yugabyte_knowledge::dashboard::nodes(s.node_resources(), &s.sources)
    {
        return attach_operational(findings, tile);
    }
    let missing_note = s.pressure.is_none().then(|| {
        collector_note(
            s,
            &[
                crate::source_id::PERFORMANCE_COUNTERS,
                crate::source_id::GLOBAL_STATUS,
                crate::source_id::DATABASE_STATS,
            ],
        )
        .or_else(|| s.notes.iter().find(|n| n.collector.contains("pressure")).map(|n| n.message.to_string()))
    });
    portable_health(HealthTileInput {
        signals: s.pressure.as_ref().map(|p| p.signals.as_slice()),
        oldest_transaction: s
            .pressure
            .as_ref()
            .and_then(|p| p.oldest_transaction.as_ref())
            .map(|tx| OldestTransactionInput { seconds: tx.seconds, state_words: tx.state_words() }),
        has_operational_health: s.has_operational_health(),
        profile,
        missing_note: missing_note.flatten(),
        findings,
    })
}
