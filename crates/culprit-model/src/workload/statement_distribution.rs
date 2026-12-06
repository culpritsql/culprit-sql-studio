//! A recorded runtime distribution owns its statement identity, observation clock and population.

use super::RuntimeDistribution;
use crate::{
    MeasurementScope, NativeIdentity, ResetMarker, Result,
    error_detail::CollectionStop,
    plan::digest,
    time::{canonical_time, valid_reset},
};
use chrono::DateTime;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct StatementRuntimeDistribution {
    /// A provider-owned statement identifier. Qualifiers are opaque to common analysis.
    pub identity: NativeIdentity,
    pub scope: MeasurementScope,
    pub observed_at: String,
    /// No continuity with another distribution or cumulative statement point is implied.
    pub reset: ResetMarker,
    pub distribution: RuntimeDistribution,
}

impl StatementRuntimeDistribution {
    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
        }
        serde_json::to_vec(&(
            &self.identity,
            self.scope,
            canonical_time(&self.observed_at)?,
            &self.distribution.source,
            self.distribution.origin,
        ))
        .map(|bytes| digest(&bytes))
        .map_err(|_| crate::locate_error!(CollectionStop::InvalidPage.error()))
    }

    pub fn is_valid(&self) -> bool {
        self.identity.is_valid()
            && self.observed_at.len() <= 64
            && DateTime::parse_from_rfc3339(&self.observed_at).is_ok()
            && valid_reset(&self.reset)
            && self.distribution.is_valid()
    }
}
