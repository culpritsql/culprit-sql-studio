//! Core adapter for the dashboard's health tile (handles Yugabyte node resources before portable health).

use culprit_checks::views::dashboard::health::{
    HealthTileInput, HeldCleanupFinding, OldestTransactionInput, OperationalHealthFinding, attach_operational,
    health as portable_health,
};
use culprit_model::Profile;
use culprit_model::finding::DashboardSignalSlot;
use culprit_model::reports::dashboard::Tile;

use super::{Report, signal_tiles::collector_note};

pub(super) fn health(report: &Report, profile: &Profile) -> Tile {
    let s = &report.snapshot;
    let operational_findings: Vec<OperationalHealthFinding<'_>> = report
        .findings
        .iter()
        .filter(|f| f.facts.signal_slot == Some(DashboardSignalSlot::OperationalHealth))
        .map(|f| OperationalHealthFinding {
            id: f.id.as_str(),
            title: &f.title,
            severity: f.severity,
            actionable: f.is_actionable(),
        })
        .collect();
    if s.pressure.as_ref().is_none_or(|p| p.signals.is_empty())
        && let Some(tile) = culprit_yugabyte_knowledge::dashboard::nodes(s.node_resources(), &s.sources)
    {
        return attach_operational(&operational_findings, tile);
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
    let held_cleanup_finding = report
        .findings
        .iter()
        .find(|f| f.facts.signal_slot == Some(DashboardSignalSlot::HeldCleanup) && f.is_actionable())
        .map(|f| HeldCleanupFinding { title: &f.title, severity: f.severity });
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
        held_cleanup_finding,
        operational_findings: &operational_findings,
    })
}
