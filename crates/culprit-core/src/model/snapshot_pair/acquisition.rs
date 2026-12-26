use crate::{ResolvedSnapshot, SnapshotDraft};
use culprit_model::{Engine, ResolvedServer, Roster, error::Result};

use super::Snapshot;

mod mssql;

/// A finished scan from an engine's adapter. It holds facts of its own engine only. The host still opens it against the
/// engine and the roster chosen for the operation, before anything else joins it.
pub struct SnapshotAcquisition(Box<Snapshot>);

impl From<Snapshot> for SnapshotAcquisition {
    fn from(snapshot: Snapshot) -> Self {
        Self(Box::new(snapshot))
    }
}

impl SnapshotAcquisition {
    /// Check a snapshot in its saved form, as a plugin or a test brings it. Native facts must belong to its source.
    pub fn from_snapshot(draft: SnapshotDraft) -> Result<Self> {
        Snapshot::try_from(draft).map(Self::from)
    }

    /// Materialize the input for host enrichment after the driver has settled and the route was rechecked.
    pub fn compose(self, owner: Engine, roster: &Roster) -> Result<SnapshotDraft> {
        let server = &self.0.base().fields().server;
        ResolvedServer::open(server, owner).map_err(|refused| refused.with_hint(server.engine.to_string()))?;
        let draft = self.0.into_draft()?;
        ResolvedSnapshot::open(&draft, roster, owner)?;
        Ok(draft)
    }
}

#[cfg(test)]
mod tests;
