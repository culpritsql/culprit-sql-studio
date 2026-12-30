//! Native Azure resource-history interpretation for one currently authenticated reader.
use culprit_model::{
    MeasurementScope, parse_utc_instant,
    resources::ResourceMeasurement,
    time::{ObservationBounds, SourceContinuity},
    valid_digest,
};
use culprit_protocol::{
    CollectionTarget, NativeReadContext, SampleHistoryDescription, SourcePartition, collector_fleet::MissingIdentity,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// `sys.dm_db_resource_stats.replica_role` reports the source's current role, not a native replica ID or proof of
/// the role at an earlier sample timestamp. In particular, ReadOnly
/// application intent reports HighAvailabilitySecondary even when the endpoint is a geo-forwarder or named
/// replica; without that intent the native values can instead be GeoReplicationForwarder or NamedReplica.
/// https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-db-resource-stats-azure-sql-database
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum MssqlResourceReplicaRole {
    Primary,
    HighAvailabilitySecondary,
    GeoReplicationForwarder,
    NamedReplica,
}
impl MssqlResourceReplicaRole {
    pub fn from_native_code(code: i64) -> Option<Self> {
        match code {
            0 => Some(Self::Primary),
            1 => Some(Self::HighAvailabilitySecondary),
            2 => Some(Self::GeoReplicationForwarder),
            3 => Some(Self::NamedReplica),
            _ => None,
        }
    }
}

impl culprit_protocol::own_rows::Lends<Self> for MssqlResourceReplicaRole {
    fn lend(&self) -> Option<&Self> {
        Some(self)
    }
}

pub const MSSQL_READABLE_RESOURCE_HISTORY_SOURCE: &str = "azure-readable-resource-history";

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum MssqlReadableResourceLimitation {
    HistoricalMemberUnknown,
    HistoricalRoleUnknown,
    SampleContinuityUnknown,
    CurrentMemberUnknown,
}

/// The native view retains about one hour. Its role code is reported at acquisition; it is not a historical
/// executor/member witness. In particular, the current reader's ReplicaID is never copied into a sample.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlReadableResourceHistory {
    pub history: SampleHistoryDescription,
    pub current_reader: Box<NativeReadContext>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub observed_role: Option<MssqlResourceReplicaRole>,
}
impl MssqlReadableResourceHistory {
    pub fn is_valid(&self) -> bool {
        self.history.is_valid()
            && self.current_reader.is_valid()
            && self.current_reader.target.engine() == crate::ID
            && self.current_reader.target.database().is_some_and(|database| database.incarnation.is_some())
            && self.current_reader.database_writable == Some(false)
            && match &self.current_reader.partition {
                SourcePartition::InstanceLocal { epoch: Some(epoch), .. } => valid_digest(epoch),
                partition => partition.hidden_part() == Some(MissingIdentity::Epoch),
            }
            && ObservationBounds::new(&self.current_reader.observed_until, &self.history.observed_at).is_some()
            && (self.observed_role.is_some() || self.history.expected_samples == 0)
    }

    pub fn accepts_point<Role: culprit_protocol::own_rows::Lends<MssqlResourceReplicaRole>>(
        &self,
        point: &ResourceMeasurement<Role>,
    ) -> bool {
        self.is_valid()
            && point.is_valid()
            && point.replica_id.is_none()
            && point.replica_role.as_ref().and_then(culprit_protocol::own_rows::Lends::lend).copied()
                == self.observed_role
            && self.observed_role.is_some()
            && point
                .metrics
                .iter()
                .all(|metric| matches!(metric.scope, MeasurementScope::Database | MeasurementScope::Server))
            && ObservationBounds::new(&self.history.from, &point.at).is_some()
            && parse_utc_instant(&point.at).ok() < parse_utc_instant(&self.history.until).ok()
    }

    pub fn matches_source(
        &self,
        target: &CollectionTarget,
        partition: &SourcePartition,
        continuity: &SourceContinuity,
        source: &str,
    ) -> bool {
        self.is_valid()
            && source == MSSQL_READABLE_RESOURCE_HISTORY_SOURCE
            && target == &self.current_reader.target
            // The retained row's native member/epoch is unknown. The current reader cannot supply it.
            && *partition == SourcePartition::Target
            && *continuity == SourceContinuity::Unverified
    }

    pub fn coverage_state(&self) -> culprit_model::Result<culprit_model::SourceState> {
        if !self.is_valid() {
            return Err(culprit_protocol::CollectionStop::InvalidPage.error());
        }
        // EOF and retained timestamp bounds do not supply historical member/role continuity.
        Ok(culprit_model::SourceState::Partial)
    }

    pub fn limitations(&self) -> Vec<MssqlReadableResourceLimitation> {
        let mut limitations = vec![
            MssqlReadableResourceLimitation::HistoricalMemberUnknown,
            MssqlReadableResourceLimitation::HistoricalRoleUnknown,
            MssqlReadableResourceLimitation::SampleContinuityUnknown,
        ];
        if !self.current_reader.has_qualified_local_owner() {
            limitations.push(MssqlReadableResourceLimitation::CurrentMemberUnknown);
        }
        limitations
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use culprit_model::{DatabaseIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind, SourceState};

    pub(crate) fn valid_history() -> MssqlReadableResourceHistory {
        let mut target = DatabaseIdentity::server(crate::ID, "shop", "sql.internal", 1433, None);
        target.incarnation = Some("inc-1".into());
        MssqlReadableResourceHistory {
            history: SampleHistoryDescription {
                from: "2026-01-01T00:00:00Z".into(),
                until: "2026-01-01T01:00:00Z".into(),
                observed_at: "2026-01-01T01:00:05Z".into(),
                expected_samples: 1,
                available_from: Some("2026-01-01T00:00:00Z".into()),
                available_until: Some("2026-01-01T00:59:45Z".into()),
                nominal_period_ms: Some(15_000),
            },
            current_reader: Box::new(NativeReadContext {
                target: target.into(),
                partition: SourcePartition::InstanceLocal {
                    member: Some(SharedResourceIdentity {
                        engine: crate::ID,
                        kind: SharedResourceKind::Node,
                        namespace: NativeIdentity::new("inc-1"),
                        native: NativeIdentity::new("replica-1"),
                    }),
                    epoch: Some("a".repeat(64)),
                },
                database_writable: Some(false),
                observed_from: "2026-01-01T01:00:00Z".into(),
                observed_until: "2026-01-01T01:00:05Z".into(),
            }),
            observed_role: Some(MssqlResourceReplicaRole::HighAvailabilitySecondary),
        }
    }

    #[test]
    fn only_a_measurement_of_the_observed_role_belongs_to_a_readable_history() {
        use crate::resources::reads::history::{Sample, fixture};
        let history = valid_history();
        let sample = Sample::decode(&fixture::row(&history.history.from)).unwrap();
        let mut point = ResourceMeasurement {
            data_io_accounting: sample.data_io_accounting,
            at: sample.at.clone(),
            replica_id: None,
            replica_role: history.observed_role,
            metrics: sample.metrics(),
        };
        assert!(history.accepts_point(&point));
        point.replica_id = Some("unproven-member".into());
        assert!(!history.accepts_point(&point));
        point.replica_id = None;
        point.replica_role = Some(MssqlResourceReplicaRole::NamedReplica);
        assert!(!history.accepts_point(&point));
        point.replica_role = None;
        assert!(!history.accepts_point(&point));
    }

    #[test]
    fn readable_resource_history_reports_partial_coverage_when_valid_and_rejects_invalid_history() {
        let mut history = valid_history();
        assert_eq!(history.coverage_state().unwrap(), SourceState::Partial);
        history.observed_role = Some(MssqlResourceReplicaRole::Primary);
        assert_eq!(history.coverage_state().unwrap(), SourceState::Partial, "its database is set to read-only");
        history.observed_role = None;
        assert!(history.coverage_state().is_err(), "its samples name no role");
        let mut missing_incarnation = valid_history();
        if let CollectionTarget::Database(database) = &mut missing_incarnation.current_reader.target {
            database.incarnation = None;
        }
        assert!(missing_incarnation.coverage_state().is_err());
    }

    #[test]
    fn a_reader_that_hides_its_start_has_to_say_which_copy_it_is() {
        let read_by = |change: fn(&mut Option<SharedResourceIdentity>, &mut Option<String>)| {
            let mut history = valid_history();
            let SourcePartition::InstanceLocal { member, epoch } = &mut history.current_reader.partition else {
                unreachable!()
            };
            change(member, epoch);
            history
        };
        let nobody_knows = |history: &MssqlReadableResourceHistory| {
            history.limitations().contains(&MssqlReadableResourceLimitation::CurrentMemberUnknown)
        };
        assert!(!nobody_knows(&valid_history()));
        let hidden = read_by(|_, epoch| *epoch = None);
        assert!(hidden.is_valid() && nobody_knows(&hidden));
        assert!(read_by(|member, _| *member = None).is_valid(), "only Hyperscale names its copies");
        assert!(!read_by(|member, epoch| (*member, *epoch) = (None, None)).is_valid());
        assert!(!read_by(|_, epoch| *epoch = Some("started".into())).is_valid());
    }
}
