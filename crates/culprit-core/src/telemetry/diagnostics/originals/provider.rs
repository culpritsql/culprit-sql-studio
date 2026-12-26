//! Positive provider verdicts from a sealed source. Classification never opens a connection.
use super::{
    CollectionDescription, CounterIncidentInterval, Deserialize, ReplicationPressureTrigger, Serialize, TS,
    TelemetryRecord,
};
use crate::telemetry::StorageWaitObservation;
use culprit_check_kit::incident_limit::{Extent, IncidentLimit, LimitedIncident};
use culprit_model::MeasurementScope;
use culprit_mssql::diagnostic_incident::{MssqlDiagnosticIncident, MssqlIncidentFamily};
use culprit_mysql_knowledge::diagnostic_incident::MysqlDiagnosticIncident;
use culprit_mysql_knowledge::incidents::MysqlIncidentFamily;
use culprit_postgres_knowledge::diagnostic_incident::PostgresDiagnosticIncident;
use culprit_postgres_knowledge::incident_history::PostgresIncidentFamily;
use culprit_postgres_knowledge::incident_history::counter_events::{
    FailurePopulation, qualified_sequence, recorded_failure,
};
use culprit_protocol::diagnostic_revision::NativeIncident;
use culprit_yugabyte_knowledge::diagnostic_incident::YugabyteDiagnosticIncident;
use culprit_yugabyte_knowledge::{
    evidence::{YB_SERVERS_METRICS_SOURCE, YB_TERMINATED_QUERIES_SOURCE},
    storage_wait::{YSQL_ASH_SOURCE, YsqlStorageWaitEvidence},
};

pub(super) mod postgres;
mod presentation;
mod recovery;
mod replication;
mod sequences;
mod source;
mod verdict;

pub use presentation::OriginalIncidentDetail;
pub use replication::mysql_purged_gtids_from_observation;
pub use source::ProviderIncidentSource;
pub use verdict::OriginalObservationVerdict;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[engine_owners(owner = Self::admission_owner)]
pub enum ProviderIncident {
    ReplicationPressure {
        trigger: Box<ReplicationPressureTrigger>,
    },
    #[serde(untagged)]
    Postgres(PostgresDiagnosticIncident),
    #[serde(untagged)]
    Mysql(MysqlDiagnosticIncident),
    #[serde(untagged)]
    Yugabyte(YugabyteDiagnosticIncident),
    #[serde(untagged)]
    Mssql(MssqlDiagnosticIncident),
}

/// An incident of one engine, with everything that only the engine knows about it.
trait EngineIncident: NativeIncident + LimitedIncident {}
impl<T: NativeIncident + LimitedIncident> EngineIncident for T {}

enum IncidentOwner<'a> {
    Replication(&'a ReplicationPressureTrigger),
    Engine(&'a dyn EngineIncident),
}

impl LimitedIncident for ProviderIncident {
    fn incident_limit(&self) -> IncidentLimit {
        match self.owner() {
            IncidentOwner::Replication(trigger) => trigger.gauge.incident_limit(),
            IncidentOwner::Engine(incident) => incident.incident_limit(),
        }
    }

    fn incident_extent(&self) -> Extent {
        match self.owner() {
            IncidentOwner::Replication(trigger) => Extent::of_bytes(Some(trigger.confirmation.value.get())),
            IncidentOwner::Engine(incident) => incident.incident_extent(),
        }
    }
}

impl ProviderIncident {
    fn admission_owner(&self) -> Option<culprit_model::EngineId> {
        self.source().admission_owner()
    }

    pub(super) fn counter_interval(&self) -> Option<CounterIncidentInterval<'_>> {
        match self {
            Self::Mysql(MysqlDiagnosticIncident::ReplicationMemberChange { interval }) => {
                Some(CounterIncidentInterval::ReplicationMember(interval))
            }
            Self::Postgres(PostgresDiagnosticIncident::PostgresReplicationErrors { interval }) => {
                Some(CounterIncidentInterval::Postgres(interval))
            }
            Self::Mysql(MysqlDiagnosticIncident::MysqlDigestRegression { regression }) => {
                Some(CounterIncidentInterval::MysqlDigest(regression))
            }
            Self::Mysql(incident) => incident.operational_change().map(CounterIncidentInterval::MysqlOperational),
            _ => None,
        }
    }

    /// Bind one concrete verdict once. Neither report consumers nor lifecycle rules dispatch by engine.
    fn owner(&self) -> IncidentOwner<'_> {
        IncidentOwner::Engine(match self {
            Self::ReplicationPressure { trigger } => return IncidentOwner::Replication(trigger),
            Self::Postgres(incident) => incident,
            Self::Mysql(incident) => incident,
            Self::Yugabyte(incident) => incident,
            Self::Mssql(incident) => incident,
        })
    }

    pub fn native(&self) -> &dyn NativeIncident {
        match self.owner() {
            IncidentOwner::Replication(trigger) => trigger,
            IncidentOwner::Engine(incident) => incident,
        }
    }

    /// Match the original row at readback. Deriving a condition that depends on a complete roster
    /// or a predecessor still requires the authenticated capture or pair of captures.
    pub(super) fn matches_point(&self, source: &CollectionDescription, row: &TelemetryRecord) -> bool {
        if ProviderIncidentSource::classify(source).is_none_or(|(kind, _)| kind != self.source()) {
            return false;
        }
        if let Some(interval) = self.counter_interval() {
            return interval.matches_after(source, row);
        }
        match self {
            Self::Postgres(PostgresDiagnosticIncident::PostgresCleanupHorizon { pin }) => source
                .cleanup_capture()
                .zip(row.cleanup_row())
                .is_some_and(|(capture, input)| capture.matches_pin(input, pin)),
            Self::ReplicationPressure { trigger } => trigger.persists(source, row),
            _ => Self::from_record(self.source(), source, row).as_ref() == Some(self),
        }
    }

    pub(super) fn source(&self) -> ProviderIncidentSource {
        match self {
            Self::Postgres(incident) => ProviderIncidentSource::Postgres(incident.family()),
            Self::Mysql(incident) => ProviderIncidentSource::Mysql(incident.family()),
            Self::Mssql(incident) => ProviderIncidentSource::Mssql(incident.family()),
            Self::Yugabyte(_) => ProviderIncidentSource::YsqlOperational,
            Self::ReplicationPressure { trigger } => trigger.gauge.incident_source(),
        }
    }

    pub(super) fn from_record(
        family: ProviderIncidentSource,
        header: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> Option<Self> {
        if let TelemetryRecord::Replication(row) = record {
            return Self::from_replication(family, header, row);
        }
        let TelemetryRecord::Operational(row) = record else { return None };
        let snapshot = header.observation.snapshot()?;
        if !snapshot.accepts(record.stream(), &row.source) {
            return None;
        }
        let incident = match (family, &row.body) {
            (ProviderIncidentSource::Mysql(MysqlIncidentFamily::ThreadPool), crate::ObservationBody::CounterSet(_)) => {
                let point = row.recorded_thread_group(snapshot)?;
                Self::Mysql(MysqlDiagnosticIncident::from_thread_group(&point)?)
            }
            (ProviderIncidentSource::Postgres(PostgresIncidentFamily::TimescaleJobs), _) => {
                let original = header.timescale_original()?.incident(row)?;
                Self::Postgres(PostgresDiagnosticIncident::from_scheduler(original)?)
            }
            (
                ProviderIncidentSource::Postgres(PostgresIncidentFamily::Sequences),
                crate::ObservationBody::CatalogCounters(point),
            ) => {
                let sequence = qualified_sequence(&row.source, point)?;
                let steps = sequences::capacity_steps(row, point, &sequence)?;
                Self::Postgres(PostgresDiagnosticIncident::SequenceBoundary {
                    sequence: sequence.name,
                    remaining_steps: std::num::NonZeroU16::new(steps),
                })
            }
            (
                ProviderIncidentSource::Postgres(PostgresIncidentFamily::Database)
                | ProviderIncidentSource::Postgres(PostgresIncidentFamily::Archiver),
                crate::ObservationBody::CounterSet(point),
            ) => {
                if point.key().ok()? != row.key {
                    return None;
                }
                let population = match family {
                    ProviderIncidentSource::Postgres(PostgresIncidentFamily::Database) => {
                        FailurePopulation::Database(&header.target.database()?.database)
                    }
                    _ => FailurePopulation::Archiver,
                };
                let failure = recorded_failure(population, &row.source, point, &snapshot.observed_until)?;
                Self::Postgres(PostgresDiagnosticIncident::from_failure(failure)?)
            }
            (ProviderIncidentSource::YsqlOperational, _) if row.source == YSQL_ASH_SOURCE => {
                let request = Box::new(YsqlStorageWaitEvidence::from_original(header, row)?.request);
                Self::Yugabyte(YugabyteDiagnosticIncident::YsqlStorageWait { request })
            }
            (ProviderIncidentSource::YsqlOperational, crate::ObservationBody::CounterSet(point))
                if row.source == YB_SERVERS_METRICS_SOURCE && point.key().ok()? == row.key =>
            {
                Self::Yugabyte(YugabyteDiagnosticIncident::from_memory(
                    point,
                    &snapshot.observed_from,
                    &snapshot.observed_until,
                )?)
            }
            (ProviderIncidentSource::YsqlOperational, body) if row.source == YB_TERMINATED_QUERIES_SOURCE => {
                let point = body.terminated_query()?;
                if point.key().ok()? != row.key {
                    return None;
                }
                Self::Yugabyte(YugabyteDiagnosticIncident::from_termination(
                    point,
                    &header.target,
                    &header.partition,
                    &header.source,
                    &snapshot.observed_until,
                )?)
            }
            (ProviderIncidentSource::Mssql(MssqlIncidentFamily::AgentJobs), _) => {
                let run = header.agent_original()?.failed_run(row)?;
                Self::Mssql(MssqlDiagnosticIncident::from_run(run))
            }
            (
                ProviderIncidentSource::Mysql(MysqlIncidentFamily::Allocators),
                crate::ObservationBody::CatalogCounters(point),
            ) => {
                let sequence = culprit_mysql_knowledge::incidents::recorded_allocator(
                    &header.target.database()?.database,
                    &row.source,
                    point,
                )?;
                let steps = sequences::capacity_steps(row, point, &sequence)?;
                Self::Mysql(MysqlDiagnosticIncident::AutoIncrementBoundary {
                    column: sequence.name,
                    remaining_steps: std::num::NonZeroU16::new(steps),
                })
            }
            (
                ProviderIncidentSource::Mysql(MysqlIncidentFamily::Galera)
                | ProviderIncidentSource::Mysql(MysqlIncidentFamily::Group),
                _,
            ) => {
                let failure = header.replication_original()?.recorded_member(row)?.failure()?;
                Self::Mysql(MysqlDiagnosticIncident::from_failure(failure))
            }
            _ => return None,
        };
        (incident.source() == family && incident.native().is_valid()).then_some(incident)
    }
}
