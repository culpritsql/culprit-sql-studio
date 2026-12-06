//! PostgreSQL and TimescaleDB's closed catalog of native originals.
use crate::timescale::jobs::evidence::{
    TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, TIMESCALE_JOB_RUNS_SOURCE, TIMESCALE_JOBS_SOURCE,
};
use crate::{
    secondary_recovery::{self, PostgresReadableSecondaryRecoveryPoint},
    transaction_metadata::{self, POSTGRES_TRANSACTION_METADATA_SOURCE, PostgresTransactionMetadata},
};
use culprit_model::MeasurementScope;
use family_knowledge::maintenance_progress::MaintenanceProgressSnapshot;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    maintenance::FreezeAge,
    maintenance_progress::PostgresMaintenanceProgressObservation,
    native_failures::log::{PostgresLogFailureObservation, PostgresLogFailuresSnapshot},
    request_work::copy::PostgresCopyWorkObservation,
    retention::{RetentionCoverage, RetentionObservation},
    settings::cohort::PostgresSettingsRead,
    source_question::PostgresQuestion,
    timescale::jobs::evidence::{
        SchedulerRow, TimescaleContinuousAggregate, TimescaleJobRun, TimescaleJobState, TimescaleJobsMetadata,
        TimescaleJobsSnapshot,
    },
};

/// Closed catalog of PostgreSQL and TimescaleDB facts across live scans, captures, and warehouse storage.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum PostgresFact<Setting, Row, Focus, Actor, Original, Conflicts, Replay> {
    SourceQuestion(PostgresQuestion),
    ReadableSecondaryRecoveryScope,
    SettingsRead(Box<PostgresSettingsRead<Setting>>),
    MultixactFreezeAge(FreezeAge),
    TimescaleJobs { snapshot: Box<TimescaleJobsSnapshot<Row>>, read_complete: bool },
    LogFailures(Box<PostgresLogFailuresSnapshot>),
    MaintenanceProgressRead(Box<MaintenanceProgressSnapshot<Focus, Row>>),
    PostgresTransactionMetadata(Box<PostgresTransactionMetadata<Actor>>),
    PostgresLog(Box<PostgresLogFailureObservation>),
    TimescaleJobState(Box<TimescaleJobState>),
    TimescaleJobRun(Box<TimescaleJobRun>),
    TimescaleContinuousAggregate(Box<TimescaleContinuousAggregate>),
    Retention(Box<RetentionObservation>),
    RetentionCoverage(RetentionCoverage),
    ReadableSecondaryRecovery(Box<PostgresReadableSecondaryRecoveryPoint<Original, Conflicts, Replay>>),
    CurrentRequestWork(Box<PostgresCopyWorkObservation>),
    MaintenanceProgress(Box<PostgresMaintenanceProgressObservation>),
    BlockingMaintenanceProgress(Box<PostgresMaintenanceProgressObservation>),
    TimescaleJobsScope { metadata: Box<TimescaleJobsMetadata> },
}

impl<Setting, Row, Focus, Actor, Original, Conflicts, Replay>
    PostgresFact<Setting, Row, Focus, Actor, Original, Conflicts, Replay>
{
    pub fn as_multixact(&self) -> Option<&FreezeAge> {
        match self {
            Self::MultixactFreezeAge(age) => Some(age),
            _ => None,
        }
    }

    pub fn default_sample_scope(&self) -> MeasurementScope {
        match self {
            Self::PostgresLog(_) => MeasurementScope::Server,
            _ => MeasurementScope::Database,
        }
    }

    pub fn is_jobs_fact(&self) -> bool {
        matches!(self, Self::TimescaleJobs { .. })
    }

    pub fn is_jobs_scope(&self) -> bool {
        matches!(self, Self::TimescaleJobsScope { .. })
    }

    pub fn is_maintenance_progress_sample(&self) -> bool {
        matches!(self, Self::MaintenanceProgress(_))
    }

    pub fn commit_context_summary(&self) -> Option<String> {
        self.is_maintenance_progress_sample().then(crate::family::maintenance_commit_context)
    }

    pub fn is_native_failures_fact(&self) -> bool {
        matches!(self, Self::LogFailures(_))
    }

    pub fn is_operational_health(&self) -> bool {
        matches!(self, Self::MultixactFreezeAge(_))
    }

    pub fn is_valid_native_failures_read(&self) -> bool {
        match self {
            Self::LogFailures(s) => s.is_valid(),
            _ => false,
        }
    }

    pub fn maintenance_progress(&self) -> Option<&MaintenanceProgressSnapshot<Focus, Row>> {
        match self {
            Self::MaintenanceProgressRead(v) => Some(v.as_ref()),
            _ => None,
        }
    }

    pub fn maintenance_progress_mut(&mut self) -> Option<&mut MaintenanceProgressSnapshot<Focus, Row>> {
        match self {
            Self::MaintenanceProgressRead(v) => Some(v.as_mut()),
            _ => None,
        }
    }

    pub fn native_failures_count(&self) -> Option<usize> {
        match self {
            Self::LogFailures(s) => Some(s.observations.len()),
            _ => None,
        }
    }
}

impl<Setting, Row, Focus, Actor, Original, Conflicts, Replay>
    PostgresFact<Setting, Row, Focus, Actor, Original, Conflicts, Replay>
where
    Row: SchedulerRow,
    Actor: transaction_metadata::TransactionActor,
    Original: secondary_recovery::RecoveryFocus,
    Conflicts: secondary_recovery::RecoveryConflicts,
    Replay: secondary_recovery::RecoveryReplay,
{
    pub fn is_valid_jobs_read(&self) -> bool {
        match self {
            Self::TimescaleJobs { snapshot, read_complete } => snapshot.is_valid_read(*read_complete),
            _ => false,
        }
    }

    pub fn is_valid_sample(&self) -> bool {
        match self {
            Self::PostgresTransactionMetadata(obs) => obs.is_valid(),
            Self::PostgresLog(obs) => obs.is_valid(),
            Self::TimescaleJobState(point) => point.is_valid(),
            Self::TimescaleJobRun(point) => point.is_valid(),
            Self::TimescaleContinuousAggregate(point) => point.is_valid(),
            Self::Retention(retainer) => retainer.is_valid(),
            Self::RetentionCoverage(coverage) => coverage.is_valid(),
            Self::ReadableSecondaryRecovery(point) => point.is_valid(),
            Self::CurrentRequestWork(point) => point.is_valid(),
            Self::MaintenanceProgress(point) => point.is_valid(),
            _ => false,
        }
    }

    pub fn matches_sample_source(&self, source: &str) -> bool {
        match self {
            Self::PostgresTransactionMetadata(_) => source == POSTGRES_TRANSACTION_METADATA_SOURCE,
            Self::PostgresLog(_) => true,
            Self::TimescaleJobState(_) => source == TIMESCALE_JOBS_SOURCE,
            Self::TimescaleJobRun(_) => source == TIMESCALE_JOB_RUNS_SOURCE,
            Self::TimescaleContinuousAggregate(_) => source == TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE,
            Self::Retention(retainer) => retainer.source == source,
            Self::RetentionCoverage(_) => source == RetentionCoverage::SOURCE,
            Self::ReadableSecondaryRecovery(_) => source == culprit_protocol::READABLE_SECONDARY_RECOVERY_SOURCE,
            Self::CurrentRequestWork(point) => point.is_valid(),
            Self::MaintenanceProgress(point) => point.is_valid(),
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::maintenance_progress::{PostgresIndexBuildProgress, PostgresMaintenanceWork};
    use culprit_model::{ActivityKey, NativeActivityIdentity};
    use family_knowledge::maintenance_command::MaintenanceCommand;

    #[test]
    fn commit_context_summary_is_present_only_for_maintenance_progress_samples() {
        let maintenance: PostgresFact<(), (), (), (), (), (), ()> =
            PostgresFact::MaintenanceProgress(Box::new(PostgresMaintenanceProgressObservation {
                observed_at: "2026-01-01T00:00:00Z".into(),
                actor: ActivityKey {
                    session: NativeActivityIdentity { id: "42".into(), generation: "2026-01-01T00:00:00Z".into() },
                    request: None,
                    transaction: None,
                },
                statement: None,
                database_oid: "16384".into(),
                relation_oid: "16385".into(),
                index_oid: Some("16386".into()),
                command: MaintenanceCommand::CreateIndexConcurrently,
                phase: "building index".into(),
                work: PostgresMaintenanceWork::IndexBuild { progress: Box::new(PostgresIndexBuildProgress::default()) },
            }));
        assert_eq!(maintenance.commit_context_summary(), Some(crate::family::maintenance_commit_context()));

        let non_maintenance: PostgresFact<(), (), (), (), (), (), ()> = PostgresFact::MultixactFreezeAge(FreezeAge {
            subject: "shop".into(),
            age: 100.0,
            freeze_max_age: Some(1_000.0),
        });
        assert_eq!(non_maintenance.commit_context_summary(), None);
    }
}
