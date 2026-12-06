//! SQL Server preserves native Extended Events rows and clears client identity for sharing.

use culprit_model::{DatabaseIdentity, Result, SharedResourceIdentity};
pub use culprit_mssql_portable::plan::{MssqlExtendedEventKind, MssqlExtendedEventObservation};
use culprit_protocol::{CollectionTarget, SourcePartition};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const MSSQL_SYSTEM_HEALTH_EVENTS_SOURCE: &str = "mssql-system-health-events";
pub const MSSQL_DATABASE_EVENTS_SOURCE: &str = "mssql-database-events";

pub fn owns_database_events(database: &DatabaseIdentity, source: &str) -> bool {
    super::owns_failure_history(&database.engine) && source == MSSQL_DATABASE_EVENTS_SOURCE
}

pub fn permits_unidentified_member(target: &CollectionTarget, partition: &SourcePartition, source: &str) -> bool {
    matches!(
        (target, partition),
        (CollectionTarget::Database(database), SourcePartition::InstanceLocal { member: None, epoch: Some(_) })
            if owns_database_events(database, source) && database.incarnation.is_some()
    )
}

/// Distinguish resource, deadlock and cancellation events from routine handled user errors.
pub fn is_incident_event(row: &MssqlExtendedEventObservation) -> bool {
    match row.kind {
        MssqlExtendedEventKind::Attention { .. } | MssqlExtendedEventKind::DeadlockReport { .. } => true,
        MssqlExtendedEventKind::ErrorReported { number, severity, intercepted, .. } => {
            if intercepted == Some(true) && severity <= 16 {
                return false;
            }
            severity >= 17
                || matches!(
                    number,
                    701 | 802 | 1101 | 1105 | 1204 | 1205 | 1222 | 3960 | 3961 | 8628 | 8645 | 8651 | 9002
                )
        }
    }
}

/// Original Extended Events source, read clocks and coverage for a selected archive.
pub struct ExtendedEventsFrame {
    pub target: CollectionTarget,
    pub partition: SourcePartition,
    pub observed_from: String,
    pub observed_until: String,
    pub complete_scope: bool,
    pub observations: Vec<MssqlExtendedEventObservation>,
}

impl ExtendedEventsFrame {
    /// SQL Server Extended Events belong either to a database archive or the shared `system_health` session.
    pub fn source_id(&self) -> Result<&'static str> {
        match &self.target {
            CollectionTarget::Database(_) => Ok(MSSQL_DATABASE_EVENTS_SOURCE),
            CollectionTarget::Shared(_) => Ok(MSSQL_SYSTEM_HEALTH_EVENTS_SOURCE),
            _ => Err(crate::row::invalid_data()),
        }
    }

    pub fn redact_statements(&mut self, grammar: &culprit_model::GrammarProfile) {
        use culprit_model::plan::DefinitionPayload;
        for observation in &mut self.observations {
            if let DefinitionPayload::Available { text, .. } = &observation.statement {
                observation.statement = DefinitionPayload::sql_with_grammar(text, grammar);
            }
        }
    }
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn database_event_epoch_does_not_authorize_another_source_or_a_missing_incarnation() {
        let mut database = DatabaseIdentity::server(crate::ID, "app", "fixture.invalid", 1433, None);
        let scope = SourcePartition::InstanceLocal { member: None, epoch: Some("native-epoch".into()) };
        assert!(!permits_unidentified_member(
            &CollectionTarget::Database(database.clone()),
            &scope,
            MSSQL_DATABASE_EVENTS_SOURCE,
        ));
        database.incarnation = Some("native-db".into());
        let target = CollectionTarget::Database(database);
        assert!(permits_unidentified_member(&target, &scope, MSSQL_DATABASE_EVENTS_SOURCE));
        assert!(!permits_unidentified_member(&target, &scope, MSSQL_SYSTEM_HEALTH_EVENTS_SOURCE));
        assert!(!permits_unidentified_member(&target, &SourcePartition::Target, MSSQL_DATABASE_EVENTS_SOURCE));
    }

    #[test]
    fn extended_events_frame_source_id_maps_database_and_shared_targets_and_rejects_server() {
        let frame = |target| ExtendedEventsFrame {
            target,
            partition: SourcePartition::Target,
            observed_from: "2026-01-01T00:00:00Z".into(),
            observed_until: "2026-01-01T00:01:00Z".into(),
            complete_scope: true,
            observations: vec![],
        };
        let database = DatabaseIdentity::server(crate::ID, "app", "fixture.invalid", 1433, None);
        assert_eq!(
            frame(CollectionTarget::Database(database.clone())).source_id().unwrap(),
            MSSQL_DATABASE_EVENTS_SOURCE
        );
        let shared = SharedResourceIdentity {
            engine: crate::ID,
            kind: culprit_model::SharedResourceKind::Instance,
            namespace: culprit_model::NativeIdentity::new("fixture.invalid:1433"),
            native: culprit_model::NativeIdentity::new("fixture"),
        };
        assert_eq!(frame(CollectionTarget::Shared(shared)).source_id().unwrap(), MSSQL_SYSTEM_HEALTH_EVENTS_SOURCE);
        let configured = culprit_model::ConfiguredConnectionIdentity {
            id: culprit_model::Digest::parse(&"0".repeat(64)).unwrap(),
            route_revision: culprit_model::Digest::parse(&"1".repeat(64)).unwrap(),
            name: "fixture".into(),
            engine: crate::ID,
        };
        let err = frame(CollectionTarget::ConfiguredConnection(configured)).source_id().unwrap_err();
        assert_eq!(culprit_protocol::CollectionStop::from_error(&err), culprit_protocol::CollectionStop::InvalidPage);
    }
}
