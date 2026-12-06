//! SQL Server preserves native Extended Events rows and clears client identity for sharing.

use culprit_model::{Result, SharedResourceIdentity};
pub use culprit_mssql_portable::plan::{MssqlExtendedEventKind, MssqlExtendedEventObservation};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const MSSQL_SYSTEM_HEALTH_EVENTS_SOURCE: &str = "mssql-system-health-events";
pub const MSSQL_DATABASE_EVENTS_SOURCE: &str = "mssql-database-events";

/// Capture bounds qualify intake, independently of native event clocks and historical coverage.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct MssqlExtendedEventsSnapshot {
    pub source: String,
    pub observed_from: String,
    pub observed_until: String,
    pub resource: Option<SharedResourceIdentity>,
    pub observations: Vec<MssqlExtendedEventObservation>,
}

impl MssqlExtendedEventsSnapshot {
    pub fn from_observations(
        source: String,
        observed_from: String,
        observed_until: String,
        resource: Option<SharedResourceIdentity>,
        mut observations: Vec<MssqlExtendedEventObservation>,
    ) -> Result<Self> {
        observations.sort_by_key(|row| row.position);
        let snapshot = Self { source, observed_from, observed_until, resource, observations };
        snapshot.is_valid().then_some(snapshot).ok_or_else(|| culprit_protocol::CollectionStop::InvalidPage.error())
    }

    pub fn is_valid(&self) -> bool {
        culprit_protocol::NativeFailureWindow {
            source: &self.source,
            observed_from: &self.observed_from,
            observed_until: &self.observed_until,
            resource: self.resource.as_ref(),
        }
        .accepts(crate::ID, &self.observations, |row| row.is_valid().then_some(row.position))
    }

    pub fn redact(&mut self) {
        for row in &mut self.observations {
            row.redact();
        }
    }

    pub fn redact_for_sharing(&mut self) {
        self.redact();
        for row in &mut self.observations {
            row.client = None;
        }
    }
}
