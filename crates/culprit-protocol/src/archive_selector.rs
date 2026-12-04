//! Route-only discovery scope. A matching key confers no native authority.
use crate::CollectionTarget;
use culprit_model::{DatabaseIdentity, Result, error_detail::DeliveryProblem, plan::digest};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(transparent)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct IncidentDatabaseSelector(String);
impl IncidentDatabaseSelector {
    pub fn from_route(database: &DatabaseIdentity) -> Result<Self> {
        let mut route = database.clone();
        route.incarnation = None;
        let bytes = serde_json::to_vec(&("incident-database-route-v1", route))
            .map_err(|_| DeliveryProblem::Integrity.error())?;
        Self::from_key(&digest(&bytes))
    }
    pub fn from_key(key: &str) -> Result<Self> {
        if !valid_selector(key) {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        Ok(Self(key.into()))
    }
    pub fn key(&self) -> &str {
        &self.0
    }
    pub fn is_valid(&self) -> bool {
        valid_selector(&self.0)
    }
}

fn valid_selector(key: &str) -> bool {
    key.len() == 64 && key.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
impl<'de> Deserialize<'de> for IncidentDatabaseSelector {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let key = String::deserialize(deserializer)?;
        Self::from_key(&key).map_err(serde::de::Error::custom)
    }
}

/// Structural view of an archive target. A route match grants no native authority.
pub trait IncidentTarget {
    fn database(&self) -> Option<&DatabaseIdentity>;
    fn is_shared(&self) -> bool;
}

impl IncidentTarget for CollectionTarget {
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

impl IncidentDatabaseSelector {
    /// A route-only search hint must describe this original target; it never supplies native ownership.
    pub fn matches_target(database: &Option<Self>, target: &impl IncidentTarget) -> bool {
        match database {
            Some(selector) => {
                target.database().and_then(|identity| Self::from_route(identity).ok()).as_ref() == Some(selector)
            }
            None => target.is_shared(),
        }
    }
}
