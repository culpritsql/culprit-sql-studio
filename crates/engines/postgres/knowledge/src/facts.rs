//! PostgreSQL and TimescaleDB's closed catalog of native originals.
use crate::family::maintenance_command::MaintenanceCommand;
use crate::maintenance_progress::PostgresIndexBuildWait;
use crate::timescale::jobs::evidence::{
    TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, TIMESCALE_JOB_RUNS_SOURCE, TIMESCALE_JOBS_SOURCE,
};
use crate::{
    secondary_recovery::{self, PostgresRecoveryEndpoint},
    transaction_metadata::{self, POSTGRES_TRANSACTION_METADATA_SOURCE, PostgresTransactionMetadata},
};
use culprit_check_kit::incident_limit::{Extent, FailureWeight};
use culprit_check_kit::sections::failures::RecordedFailure;
use culprit_model::MeasurementScope;
use culprit_model::i18n::ReportText;
use culprit_model::{Error, locate_error};
use culprit_protocol::StateSnapshotDescription;
use culprit_protocol::reports::maintenance_progress_report::MaintenanceProgressEntry;
use culprit_protocol::secondary_recovery::SecondaryRecoveryPoint;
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
pub enum PostgresFact<Row, Focus, Actor, Original, Conflicts, Replay> {
    SourceQuestion(PostgresQuestion),
    ReadableSecondaryRecoveryScope,
    SettingsRead(Box<PostgresSettingsRead>),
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
    ReadableSecondaryRecovery(Box<SecondaryRecoveryPoint<Original, PostgresRecoveryEndpoint<Conflicts, Replay>>>),
    CurrentRequestWork(Box<PostgresCopyWorkObservation>),
    MaintenanceProgress(Box<PostgresMaintenanceProgressObservation>),
    BlockingMaintenanceProgress(Box<PostgresMaintenanceProgressObservation>),
    TimescaleJobsScope { metadata: Box<TimescaleJobsMetadata> },
}

#[derive(Serialize)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
enum PublishedSnapshot<'a, D> {
    Jobs { snapshot: &'a StateSnapshotDescription<D>, metadata: &'a TimescaleJobsMetadata },
}

impl<Row, Focus, Actor, Original, Conflicts, Replay> PostgresFact<Row, Focus, Actor, Original, Conflicts, Replay> {
    pub fn failure_weight(&self) -> Option<FailureWeight> {
        let Self::PostgresLog(row) = self else { return None };
        crate::native_failures::incident_weight(row)
    }

    pub fn recorded_failure(&self) -> Option<RecordedFailure<'_>> {
        let Self::PostgresLog(row) = self else { return None };
        Some(crate::native_failures::recorded_failure(row))
    }

    /// What this row adds to the trouble that it shows.
    pub fn incident_extent(&self) -> Extent {
        if matches!(self, Self::PostgresLog(_)) { Extent::times(1) } else { Extent::default() }
    }

    pub fn singleton_envelope(&self) -> Option<(&str, MeasurementScope)> {
        match self {
            Self::SettingsRead(_) => Some((culprit_model::coverage::sources::SETTINGS, MeasurementScope::Database)),
            Self::TimescaleJobs { .. } => Some((TIMESCALE_JOBS_SOURCE, MeasurementScope::Database)),
            Self::LogFailures(v) => Some((v.source.as_str(), MeasurementScope::Server)),
            Self::MaintenanceProgressRead(v) => Some((v.source.as_str(), MeasurementScope::Database)),
            _ => None,
        }
    }

    pub fn record_definitions<'a>(&'a self, fields: &mut culprit_protocol::DefinitionFields<'a, '_>)
    where
        Actor: culprit_protocol::StatementPayload,
        Original: culprit_protocol::StatementPayload,
    {
        use culprit_protocol::DefinitionContentKind::Sql;
        match self {
            Self::PostgresTransactionMetadata(value) => {
                for (index, cache) in value.caches.iter().enumerate() {
                    fields.add_request(format_args!("caches/{index}/actor"), &cache.actor);
                }
            }
            Self::PostgresLog(value) => fields.add(Sql, "statement", &value.statement),
            Self::ReadableSecondaryRecovery(value) => fields.add_request("focus/original", &*value.focus),
            Self::CurrentRequestWork(value) => fields.add(Sql, "statement", &value.statement),
            // Rows without a statement.
            Self::Retention(_)
            | Self::RetentionCoverage(_)
            | Self::TimescaleJobState(_)
            | Self::TimescaleJobRun(_)
            | Self::TimescaleContinuousAggregate(_)
            | Self::MaintenanceProgress(_)
            | Self::BlockingMaintenanceProgress(_) => {}
            // Whole reads belong to a scan. The archive takes their rows one by one.
            Self::SettingsRead(_)
            | Self::MultixactFreezeAge(_)
            | Self::TimescaleJobs { .. }
            | Self::LogFailures(_)
            | Self::MaintenanceProgressRead(_) => {}
            // What a read was asked.
            Self::SourceQuestion(_) | Self::ReadableSecondaryRecoveryScope | Self::TimescaleJobsScope { .. } => {}
        }
    }

    pub fn as_multixact(&self) -> Option<&FreezeAge> {
        match self {
            Self::MultixactFreezeAge(age) => Some(age),
            _ => None,
        }
    }

    pub fn jobs_context(&self) -> Option<&culprit_protocol::NativeReadContext> {
        match self {
            Self::TimescaleJobs { snapshot, .. } => Some(&snapshot.context),
            _ => None,
        }
    }

    pub fn is_jobs_fact(&self) -> bool {
        matches!(self, Self::TimescaleJobs { .. })
    }

    pub fn published_snapshot<'a, D: Serialize>(
        &'a self,
        snapshot: &'a StateSnapshotDescription<D>,
    ) -> Option<impl Serialize + 'a> {
        let Self::TimescaleJobsScope { metadata } = self else { return None };
        Some(PublishedSnapshot::Jobs { snapshot, metadata })
    }

    /// The public blocking closure covers the request only. Its private maintenance sample stays separate.
    pub fn publishes_blocking_context(&self) -> bool {
        matches!(self, Self::BlockingMaintenanceProgress(_))
    }

    pub fn bind_jobs(&self, rows: culprit_protocol::scheduler::SchedulerRows<Row>, read_complete: bool) -> Option<Self>
    where
        Row: SchedulerRow,
    {
        let Self::TimescaleJobsScope { metadata } = self else {
            return None;
        };
        let snapshot = rows.with_metadata(metadata.as_ref().clone(), read_complete)?;
        Some(Self::TimescaleJobs { snapshot, read_complete })
    }

    pub fn is_jobs_scope(&self) -> bool {
        matches!(self, Self::TimescaleJobsScope { .. })
    }

    pub fn current_request_work(&self) -> Option<&PostgresCopyWorkObservation> {
        if let Self::CurrentRequestWork(point) = self { Some(point) } else { None }
    }

    pub fn maintenance_point(&self) -> Option<&PostgresMaintenanceProgressObservation> {
        if let Self::MaintenanceProgress(point) = self { Some(point) } else { None }
    }

    /// The point, if the view behind this source can report such a command.
    pub fn maintenance_point_from(&self, source: &str) -> Option<&PostgresMaintenanceProgressObservation> {
        self.maintenance_point().filter(|point| point.work.matches_source(source))
    }

    pub fn maintenance_progress_entry(
        &self,
        limitations: &mut Vec<String>,
    ) -> culprit_model::Result<MaintenanceProgressEntry<MaintenanceCommand, PostgresIndexBuildWait>> {
        let row = self
            .maintenance_point()
            .ok_or_else(|| locate_error!(Error::invalid(culprit_model::t!("view.maintenance_progress.invalid"))))?;
        let entry = row.entry()?;
        Self::collect_maintenance_limitations([self], limitations);
        Ok(entry)
    }

    pub fn is_commit_observation(&self) -> bool {
        self.maintenance_point().is_some()
    }

    pub fn collect_maintenance_limitations<'a>(
        facts: impl IntoIterator<Item = &'a Self, IntoIter: Clone>,
        limitations: &mut Vec<String>,
    ) where
        Self: 'a,
    {
        let works = facts.into_iter().filter_map(|fact| match fact {
            Self::MaintenanceProgress(row) => Some(&row.work),
            _ => None,
        });
        crate::maintenance_progress::limitations(works, limitations);
    }

    pub fn commit_context_summary(&self) -> Option<ReportText> {
        self.maintenance_point().is_some().then(crate::family::maintenance_commit_context)
    }

    pub fn native_failure_buffer(
        &self,
    ) -> Option<culprit_check_kit::sections::failures::FailureView<'_, PostgresLogFailureObservation>> {
        let Self::LogFailures(buffer) = self else { return None };
        Some(crate::native_failures::view(buffer))
    }

    pub fn is_operational_health(&self) -> bool {
        matches!(self, Self::MultixactFreezeAge(_))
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
}

impl<Row, Focus, Actor, Original, Conflicts, Replay> PostgresFact<Row, Focus, Actor, Original, Conflicts, Replay>
where
    Row: SchedulerRow,
    Actor: transaction_metadata::TransactionActor,
    Original: culprit_protocol::secondary_recovery::RecoveryFocus,
    Conflicts: secondary_recovery::RecoveryConflicts,
    Replay: secondary_recovery::RecoveryReplay,
{
    pub fn recovery_window(&self) -> Option<culprit_protocol::secondary_recovery::RecoveryWindow<'_, Original>> {
        match self {
            Self::ReadableSecondaryRecovery(point) => point.verified_window(),
            _ => None,
        }
    }

    /// A standby cancels a query that holds up recovery, by default after 30 seconds (`max_standby_streaming_delay`).
    /// Nothing is left to read about it then.
    pub fn is_urgent_question(&self) -> bool {
        matches!(self, Self::ReadableSecondaryRecoveryScope)
    }

    pub fn is_valid_jobs_read(&self) -> bool {
        match self {
            Self::TimescaleJobs { snapshot, read_complete } => snapshot.is_valid_read(*read_complete),
            _ => false,
        }
    }
}

impl<Row, Focus, Actor, Original, Conflicts, Replay> culprit_protocol::SamplePayload
    for PostgresFact<Row, Focus, Actor, Original, Conflicts, Replay>
where
    Row: SchedulerRow,
    Actor: transaction_metadata::TransactionActor,
    Original: culprit_protocol::secondary_recovery::RecoveryFocus,
    Conflicts: secondary_recovery::RecoveryConflicts,
    Replay: secondary_recovery::RecoveryReplay,
{
    fn sample_scope(&self) -> MeasurementScope {
        match self {
            Self::PostgresLog(_) => MeasurementScope::Server,
            Self::Retention(holder) => holder.scope,
            _ => MeasurementScope::Database,
        }
    }

    fn valid_sample_from(&self, source: &str) -> bool {
        match self {
            Self::PostgresTransactionMetadata(obs) => source == POSTGRES_TRANSACTION_METADATA_SOURCE && obs.is_valid(),
            Self::PostgresLog(obs) => obs.is_valid(),
            Self::TimescaleJobState(point) => source == TIMESCALE_JOBS_SOURCE && point.is_valid(),
            Self::TimescaleJobRun(point) => source == TIMESCALE_JOB_RUNS_SOURCE && point.is_valid(),
            Self::TimescaleContinuousAggregate(point) => {
                source == TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE && point.is_valid()
            }
            Self::Retention(retainer) => retainer.source == source && retainer.is_valid(),
            Self::RetentionCoverage(coverage) => source == RetentionCoverage::SOURCE && coverage.is_valid(),
            Self::ReadableSecondaryRecovery(point) => {
                source == culprit_protocol::READABLE_SECONDARY_RECOVERY_SOURCE && point.is_valid()
            }
            Self::CurrentRequestWork(point) => point.is_valid(),
            Self::MaintenanceProgress(point) => point.is_valid(),
            _ => false,
        }
    }

    fn matches_sample_key(&self, key: &str) -> bool {
        let expected = match self {
            Self::PostgresTransactionMetadata(obs) => obs.key(),
            Self::PostgresLog(obs) => obs.key(),
            Self::TimescaleJobState(point) => point.key(),
            Self::TimescaleJobRun(point) => point.key(),
            Self::TimescaleContinuousAggregate(point) => point.key(),
            Self::Retention(retainer) => retainer.key(),
            Self::RetentionCoverage(coverage) => coverage.key(),
            Self::ReadableSecondaryRecovery(point) => point.key(),
            Self::CurrentRequestWork(point) => point.key(),
            Self::MaintenanceProgress(point) => point.key(),
            _ => return false,
        };
        expected.is_ok_and(|expected| expected == key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::maintenance_progress::{
        PostgresAnalyzeProgress, PostgresIndexBuildProgress, PostgresMaintenanceWork, PostgresVacuumProgress,
    };
    use culprit_model::{ActivityKey, NativeActivityIdentity};
    use family_knowledge::maintenance_command::MaintenanceCommand;

    type TestFact = PostgresFact<(), (), (), (), (), ()>;

    fn maintenance_observation(
        command: MaintenanceCommand,
        work: PostgresMaintenanceWork,
    ) -> PostgresMaintenanceProgressObservation {
        PostgresMaintenanceProgressObservation {
            observed_at: "2026-01-01T00:00:00Z".into(),
            actor: ActivityKey {
                session: NativeActivityIdentity { id: "42".into(), generation: "g1".into() },
                request: None,
                transaction: None,
            },
            statement: None,
            database_oid: "16384".into(),
            relation_oid: "24576".into(),
            index_oid: None,
            command,
            phase: "scanning heap".into(),
            work,
        }
    }

    #[test]
    fn commit_observation_matches_only_maintenance_progress_samples() {
        let point = maintenance_observation(
            MaintenanceCommand::Vacuum,
            PostgresMaintenanceWork::Vacuum { progress: Default::default() },
        );
        assert!(TestFact::MaintenanceProgress(Box::new(point.clone())).is_commit_observation());
        assert!(!TestFact::BlockingMaintenanceProgress(Box::new(point)).is_commit_observation());
        assert!(!TestFact::ReadableSecondaryRecoveryScope.is_commit_observation());
    }

    #[test]
    fn collect_maintenance_limitations_emits_locker_and_cost_delay_only_when_applicable() {
        let zero_locker = TestFact::MaintenanceProgress(Box::new(maintenance_observation(
            MaintenanceCommand::CreateIndexConcurrently,
            PostgresMaintenanceWork::IndexBuild {
                progress: Box::new(PostgresIndexBuildProgress {
                    current_locker_pid: Some("0".into()),
                    ..Default::default()
                }),
            },
        )));
        let active_locker = TestFact::MaintenanceProgress(Box::new(maintenance_observation(
            MaintenanceCommand::CreateIndexConcurrently,
            PostgresMaintenanceWork::IndexBuild {
                progress: Box::new(PostgresIndexBuildProgress {
                    current_locker_pid: Some("99".into()),
                    ..Default::default()
                }),
            },
        )));
        let vacuum_delay = TestFact::MaintenanceProgress(Box::new(maintenance_observation(
            MaintenanceCommand::Vacuum,
            PostgresMaintenanceWork::Vacuum {
                progress: Box::new(PostgresVacuumProgress { cost_delay_ms: Some("10".into()), ..Default::default() }),
            },
        )));
        let analyze_delay = TestFact::MaintenanceProgress(Box::new(maintenance_observation(
            MaintenanceCommand::Analyze,
            PostgresMaintenanceWork::Analyze {
                progress: Box::new(PostgresAnalyzeProgress { cost_delay_ms: Some("5".into()), ..Default::default() }),
            },
        )));
        let non_maintenance = TestFact::ReadableSecondaryRecoveryScope;

        let mut none = Vec::new();
        TestFact::collect_maintenance_limitations([&zero_locker, &non_maintenance], &mut none);
        assert!(none.is_empty());

        let mut both = Vec::new();
        TestFact::collect_maintenance_limitations([&active_locker, &vacuum_delay, &analyze_delay], &mut both);
        assert_eq!(both.len(), 2);
        assert_eq!(both[0], culprit_model::t!("view.maintenance_progress.limit.locker"));
        assert_eq!(both[1], culprit_model::t!("view.maintenance_progress.limit.cost_delay"));
    }

    #[test]
    fn commit_context_summary_is_present_only_for_maintenance_progress_samples() {
        let maintenance: PostgresFact<(), (), (), (), (), ()> =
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

        let non_maintenance: PostgresFact<(), (), (), (), (), ()> = PostgresFact::MultixactFreezeAge(FreezeAge {
            subject: "shop".into(),
            age: 100.0,
            freeze_max_age: Some(1_000.0),
        });
        assert_eq!(non_maintenance.commit_context_summary(), None);
    }
}
