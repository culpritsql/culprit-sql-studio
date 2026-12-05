//! Reporting durable and live collection outcomes without opening a native source.
use crate::delivery::journal::DeliveryJournal;
use culprit_model::Result;
use culprit_protocol::{
    DeliveryBacklog, DeliveryEntry, FleetCollectionEvent, MonitoringEnrollmentSummary, QuarantineCounts,
    RecoveredQuarantine,
};

/// The two independent delivery journals whose quarantines remain visible at startup.
#[derive(Clone, Copy, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryJournalRole {
    Archive,
    Delivery,
}

pub trait ServiceReporter: Sync {
    /// Source-free startup enrollment. Unsupported/withheld work is separate from failed capture attempts.
    fn enrollment(&self, _summary: &MonitoringEnrollmentSummary) -> Result<()> {
        Ok(())
    }
    /// Retained-evidence analysis has its own outcome; successful capture or delivery does not imply a diagnosis.
    fn synthesis(&self, _turn: &crate::synthesis_health::SynthesisTurn) -> Result<()> {
        Ok(())
    }
    fn saved_outbox_quarantines(
        &self,
        _entries: &[RecoveredQuarantine],
        _rules: &QuarantineCounts,
        _omitted: u32,
    ) -> Result<()> {
        Ok(())
    }
    fn saved_quarantines(
        &self,
        _role: DeliveryJournalRole,
        _entries: &[DeliveryEntry],
        _backlog: &DeliveryBacklog,
    ) -> Result<()> {
        Ok(())
    }
    fn collection(&self, event: &FleetCollectionEvent) -> Result<()>;
    fn delivery(&self, previous: Option<&DeliveryEntry>, result: Result<DeliveryEntry>) -> Result<()>;
    fn source_paused(&self, error: &culprit_model::Error) -> Result<()>;
}

/// Report durable state without calling the reporter that counts live operations.
pub async fn report_saved_quarantines(
    journal: &DeliveryJournal,
    role: DeliveryJournalRole,
    reporter: &dyn ServiceReporter,
) -> Result<()> {
    let backlog = journal.health_reader().backlog().await?;
    if backlog.quarantined == 0 {
        return Ok(());
    }
    let mut entries = Vec::new();
    let mut after = 0;
    while entries.len() < crate::quarantine::MAX_REPORTED_ENTRIES {
        let page = journal.quarantine_page(after).await?;
        if page.is_empty() {
            break;
        }
        for (ordinal, entry) in page.into_iter().take(crate::quarantine::MAX_REPORTED_ENTRIES - entries.len()) {
            entries.push(entry);
            after = ordinal;
        }
    }
    reporter.saved_quarantines(role, &entries, &backlog)
}
