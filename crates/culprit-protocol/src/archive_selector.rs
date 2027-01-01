//! What an archive finds the captures of one target by. A matching key confers no native authority.
use crate::CollectionTarget;
use culprit_model::{DatabaseIdentity, Digest, Result, SharedResourceIdentity, error_detail::DeliveryProblem};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// The database that something belongs to. What happens to a whole server, pool, cluster or node belongs to none of its
/// databases, so that has a key of its own.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(transparent)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct IncidentDatabaseSelector(Digest);
impl IncidentDatabaseSelector {
    /// None for a connection whose database nobody has seen yet.
    pub fn of(target: &CollectionTarget) -> Result<Option<Self>> {
        match target {
            CollectionTarget::Database(database) => Self::from_route(database).map(Some),
            CollectionTarget::Shared(resource) => Self::of_shared(resource).map(Some),
            CollectionTarget::ConfiguredConnection(_) => Ok(None),
        }
    }

    pub fn of_shared(resource: &SharedResourceIdentity) -> Result<Self> {
        Self::from_key(&resource.telemetry_id()?)
    }

    pub fn from_route(database: &DatabaseIdentity) -> Result<Self> {
        let mut route = database.clone();
        route.incarnation = None;
        Digest::json(&("incident-database-route-v1", route)).map(Self).map_err(|_| DeliveryProblem::Integrity.error())
    }

    pub fn from_key(key: &str) -> Result<Self> {
        Digest::parse(key).map(Self).map_err(|_| DeliveryProblem::InvalidContract.error())
    }

    pub fn key(&self) -> &str {
        self.0.as_str()
    }

    /// A route-only search hint must describe this original target; it never supplies native ownership.
    pub fn matches_target(database: &Option<Self>, target: &CollectionTarget) -> bool {
        database.is_some() && Self::of(target).is_ok_and(|own| own == *database)
    }
}
