//! SQL Server preserves native Extended Events rows and clears client identity for sharing.

use culprit_model::{DatabaseIdentity, Result, SharedResourceIdentity};
pub use culprit_mssql_portable::plan::{MssqlExtendedEventKind, MssqlExtendedEventObservation};
use culprit_protocol::{CollectionTarget, DiagnosticInputIneligibility, SourcePartition};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const MSSQL_SYSTEM_HEALTH_EVENTS_SOURCE: &str = "mssql-system-health-events";
pub const MSSQL_DATABASE_EVENTS_SOURCE: &str = "mssql-database-events";

pub fn owns_database_events(database: &DatabaseIdentity, source: &str) -> bool {
    super::owns_failure_history(&database.engine) && source == MSSQL_DATABASE_EVENTS_SOURCE
}

/// Database-scoped Extended Events attest the database incarnation and native
/// process epoch but cannot name a member of the shared server.
pub fn qualify_database_events(
    target: &CollectionTarget,
    partition: &SourcePartition,
    source: &str,
) -> std::result::Result<(), DiagnosticInputIneligibility> {
    use DiagnosticInputIneligibility as Issue;
    let Some(database) = target.database().filter(|database| owns_database_events(database, source)) else {
        return Err(Issue::SharedOwnershipUnavailable);
    };
    let SourcePartition::InstanceLocal { member: None, epoch } = partition else {
        return Err(Issue::DatabaseReadOwnerUnavailable);
    };
    if database.incarnation.is_none() {
        return Err(Issue::DatabaseReadOwnerUnavailable);
    }
    epoch.as_ref().map(|_| ()).ok_or(Issue::NativeEpochUnavailable)
}

pub fn permits_unidentified_member(target: &CollectionTarget, partition: &SourcePartition, source: &str) -> bool {
    qualify_database_events(target, partition, source).is_ok()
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
        for observation in &mut self.observations {
            observation.statement.redact_for_grammar(grammar);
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
            row.database = None;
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

    fn event_row() -> MssqlExtendedEventObservation {
        MssqlExtendedEventObservation {
            position: 0,
            kind: MssqlExtendedEventKind::Attention { native_duration: Some(u64::MAX.to_string()) },
            timestamp: Some("2026-10-25T03:30:00".into()),
            timestamp_utc: None,
            event_sequence: None,
            session_id: Some("59".into()),
            request_id: Some("0".into()),
            transaction_id: None,
            database_id: Some("8".into()),
            database: Some("context-only".into()),
            client: Some(culprit_model::plan::ActivityClient {
                application: Some("driver-label".into()),
                user: Some("private-user".into()),
                host: Some("private-host".into()),
            }),
            statement: culprit_model::plan::DefinitionPayload::sql_with_grammar(
                "SELECT 'private-literal' WHERE id=42",
                culprit_mssql_portable::PROFILE.grammar(),
            ),
        }
    }

    #[test]
    fn missing_local_dst_and_explicit_offset_clocks_are_distinct_and_not_repaired_with_intake_time() {
        let mut row = event_row();
        for (native, expected) in [
            (None, None),
            (Some("2026-10-25T03:30:00"), None),
            (Some("2026-10-25T03:30:00+02:00"), Some("2026-10-25T01:30:00.000000000Z")),
        ] {
            row.timestamp = native.map(str::to_owned);
            row.timestamp_utc = native.and_then(MssqlExtendedEventObservation::qualified_timestamp);
            assert_eq!(row.timestamp_utc.as_deref(), expected);
            assert!(row.is_valid());
            row.timestamp_utc = Some("2026-11-22T12:00:00Z".into());
            assert!(!row.is_valid());
        }
        for native in ["not-a-clock", "2026-10-25T03:30:00.1234567890", "2016-12-31T23:59:60Z"] {
            row.timestamp = Some(native.into());
            row.timestamp_utc = None;
            assert!(!row.is_valid(), "{native}");
        }
    }

    #[test]
    fn native_numbers_nulls_and_unclassified_outcomes_are_retained_without_generations_or_timeout_claims() {
        let mut row = event_row();
        assert!(row.is_valid());
        for bad in ["-1", "+59", "059", "2147483648"] {
            row.session_id = Some(bad.into());
            assert!(!row.is_valid());
        }
        row.session_id = None;
        row.request_id = None;
        for severity in [0, 10, 16, 25] {
            row.kind = MssqlExtendedEventKind::ErrorReported {
                number: 50001,
                severity,
                state: 255,
                intercepted: Some(true),
                user_defined: Some(true),
            };
            assert!(row.is_valid());
        }
        row.kind = MssqlExtendedEventKind::ErrorReported {
            number: 701,
            severity: 26,
            state: 1,
            intercepted: None,
            user_defined: None,
        };
        assert!(!row.is_valid());
        row.kind = MssqlExtendedEventKind::DeadlockReport { graphs: 0 };
        assert!(!row.is_valid());
    }

    #[test]
    fn ordinary_canonical_redaction_retains_native_client_context_but_explicit_sharing_withdraws_it() {
        let row = event_row();
        let mut snapshot = MssqlExtendedEventsSnapshot {
            source: "supplied-mssql-event-xml".into(),
            observed_from: "2026-11-22T12:00:00Z".into(),
            observed_until: "2026-11-22T12:00:01Z".into(),
            resource: None,
            observations: vec![row],
        };
        assert!(snapshot.is_valid());
        snapshot.redact();
        let row = &snapshot.observations[0];
        assert_eq!(row.client.as_ref().unwrap().user.as_deref(), Some("private-user"));
        assert!(!serde_json::to_string(&snapshot).unwrap().contains("private-literal"));
        snapshot.redact_for_sharing();
        assert!(snapshot.is_valid());
        let text = serde_json::to_string(&snapshot).unwrap();
        assert!(!text.contains("private-user"));
        assert!(!text.contains("private-host"));
    }

    #[test]
    fn imported_context_cannot_borrow_a_foreign_engine_or_a_pool_resource_owner() {
        let mut snapshot = MssqlExtendedEventsSnapshot {
            source: "supplied-mssql-event-xml".into(),
            observed_from: "2026-11-22T12:00:00Z".into(),
            observed_until: "2026-11-22T12:00:01Z".into(),
            resource: Some(SharedResourceIdentity {
                engine: culprit_model::EngineId::from_static("other-engine"),
                kind: culprit_model::SharedResourceKind::Instance,
                namespace: culprit_model::NativeIdentity::new("native-namespace"),
                native: culprit_model::NativeIdentity::new("native-instance"),
            }),
            observations: vec![event_row()],
        };
        assert!(snapshot.resource.as_ref().unwrap().is_valid());
        assert!(!snapshot.is_valid());
        let resource = snapshot.resource.as_mut().unwrap();
        resource.engine = crate::ID;
        resource.kind = culprit_model::SharedResourceKind::Pool;
        assert!(!snapshot.is_valid());
        snapshot.resource = None;
        assert!(snapshot.is_valid(), "unowned supplied artifact remains useful without current authority");
    }
}
