//! Route-only discovery scope. A matching key confers no native authority.
use crate::CollectionTarget;
use culprit_model::{DatabaseIdentity, Digest, Result, error_detail::DeliveryProblem};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(transparent)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct IncidentDatabaseSelector(Digest);
impl IncidentDatabaseSelector {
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
        match database {
            Some(selector) => {
                target.database().and_then(|identity| Self::from_route(identity).ok()).as_ref() == Some(selector)
            }
            None => matches!(target, CollectionTarget::Shared(_)),
        }
    }
}
