//! Route-only discovery scope. A matching key never proves native incarnation, membership or action authority.
use crate::{DatabaseIdentity, telemetry::CollectionTarget};
pub use culprit_protocol::IncidentDatabaseSelector;

impl culprit_protocol::IncidentTarget for CollectionTarget {
    fn database(&self) -> Option<&DatabaseIdentity> {
        match self {
            Self::Database(identity) => Some(identity),
            _ => None,
        }
    }

    fn is_shared(&self) -> bool {
        matches!(self, Self::Shared(_))
    }
}
