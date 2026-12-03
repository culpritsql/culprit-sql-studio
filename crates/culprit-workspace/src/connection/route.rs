//! Captured metadata owns the saved identity and the independent native qualification fence.
use super::*;

#[derive(Clone)]
pub(crate) struct SavedRoute {
    pub name: String,
    pub stored: StoredConnection,
    pub revision: String,
    pub(super) changed: fn(&str) -> Error,
}

impl SavedRoute {
    pub(crate) fn action_route(&self) -> culprit_core::SessionActionRoute {
        culprit_core::SessionActionRoute { connection: self.name.clone(), revision: self.revision.clone() }
    }
}

/// The saved row owns the generation. Native interfaces still carry a fixed-width wire fence.
pub(crate) fn revision(stored: &StoredConnection) -> Result<String> {
    serde_json::to_vec(&("saved-source-route-v3", &stored.id, &stored.generation))
        .map(|bytes| culprit_core::telemetry::digest(&bytes))
        .map_err(|_| culprit_core::telemetry::CollectionStop::InvalidPage.error())
}
