//! PostgreSQL and TimescaleDB's closed catalog of native originals.
pub mod rows;
pub mod scan;

use crate::timescale::jobs::evidence::{
    TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, TIMESCALE_JOB_RUNS_SOURCE, TIMESCALE_JOBS_SOURCE,
};
use culprit_check_kit::incident_limit::{Extent, FailureWeight};
use culprit_check_kit::sections::failures::RecordedFailure;
use culprit_model::MeasurementScope;
use culprit_protocol::{
    DefinitionFields, StateSnapshotDescription,
    activity::{ActivityLock, ActivityRequestFocus, RequestPoint},
    declared_reads::RowsOfReads,
    maintenance_progress::MaintenanceProgressSnapshot,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    backend_activity::HostSession,
    maintenance::FreezeAge,
    maintenance_progress::PostgresMaintenanceProgressObservation,
    native_failures::{PostgresLogFailureObservation, PostgresLogFailuresSnapshot},
    reads::{InTable, Read, every_read},
    request_work::copy::PostgresCopyWorkObservation,
    retention::{RetentionCoverage, RetentionSnapshot},
    secondary_recovery::{RecoveryConflicts, RecoveryReplay},
    settings::cohort::PostgresSettingsRead,
    source_question::PostgresQuestion,
    subscription_writers::SubscriptionWriters,
    timescale::jobs::evidence::{SchedulerRow, TimescaleJobsMetadata, TimescaleJobsSnapshot},
};

macro_rules! declare_facts {
    (
        lists { $($list:ident = $list_read:ty => $list_fact:ident($list_row:ty);)* }
        pages { $($page:ident = $page_read:ty $(=> $($page_fact:ident($page_row:ty)),+)?;)* }
        questions { $($(#[$doc:meta])* $question:ident = $question_read:ty => $question_fact:ident($question_row:ty);)* }
        own { $($own:ident = $own_read:ty $(=> $($own_fact:ident($own_row:ty)),+)?;)* }
    ) => {
        declare_facts! {
            $($list_fact($list_row) of $list_read,)*
            $($($($page_fact($page_row) of $page_read,)+)?)*
            $($question_fact($question_row) of $question_read,)*
            $($($($own_fact($own_row) of $own_read,)+)?)*
        }
    };
    ($($fact:ident($row:ty) of $read:ty,)*) => {
        /// Closed catalog of PostgreSQL and TimescaleDB facts across live scans, captures, and warehouse storage.
        #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
        #[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
        #[derive(culprit_model::EngineOwners)]
        #[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
        // `ts-rs` can't look into the types that come from the table.
        #[ts(bound = "Row: TS, Focus: TS, Actor: TS, Original: TS, Conflicts: TS, Replay: TS")]
        pub enum PostgresFact<Row, Focus, Actor, Original, Conflicts, Replay> {
            SourceQuestion(PostgresQuestion),
            ReadableSecondaryRecoveryScope,
            SettingsRead(Box<PostgresSettingsRead>),
            MultixactFreezeAge(FreezeAge),
            TimescaleJobs {
                snapshot: Box<TimescaleJobsSnapshot<Row>>,
                read_complete: bool,
            },
            LogFailures(Box<PostgresLogFailuresSnapshot>),
            MaintenanceProgressRead(Box<MaintenanceProgressSnapshot<Focus, Row>>),
            PostgresLog(Box<PostgresLogFailureObservation>),
            /// Everything that a scan saw holding its cleanup back, and how far each read could see.
            RetentionRead(Box<RetentionSnapshot>),
            BlockingMaintenanceProgress(Box<PostgresMaintenanceProgressObservation>),
            TimescaleJobsScope {
                metadata: Box<TimescaleJobsMetadata>,
            },

            // The rows of the table's reads.
            $($fact(Box<$row>),)*
        }

        impl<Row, Focus, Actor, Original, Conflicts, Replay>
            PostgresFact<Row, Focus, Actor, Original, Conflicts, Replay>
        {
            /// The read of the table whose rows these are. `None` for what a scan makes, what a read was asked and what the
            /// server's log says.
            pub(crate) fn read(&self) -> Option<Read> {
                match self {
                    $(Self::$fact(_) => Some(<$read as InTable>::READ),)*
                    _ => None,
                }
            }
        }

        culprit_protocol::rows_of_reads! {
            impl[
                Row, Focus, N: HostSession, L: ActivityLock, Conflicts: RecoveryConflicts + 'static,
                Replay: RecoveryReplay + 'static
            ]
            FactOf<Row, Focus, N, L, Conflicts, Replay> { $($fact of $read),* }
        }

        /// The facts of the table, for a `match` that also names every other fact. So a new one of those doesn't compile
        /// without a rule.
        macro_rules! facts_of_reads {
            () => { $(Self::$fact(_))|* };
        }
        pub(crate) use facts_of_reads;
    };
}
every_read! { declare_facts }

/// The facts with the requests of a host in them.
pub type FactOf<Row, Focus, N, L, Conflicts, Replay> =
    PostgresFact<Row, Focus, RequestPoint<N, L>, ActivityRequestFocus<RequestPoint<N, L>>, Conflicts, Replay>;

#[derive(Serialize)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
enum PublishedSnapshot<'a, D> {
    Jobs { snapshot: &'a StateSnapshotDescription<D>, metadata: &'a TimescaleJobsMetadata },
}

impl<Row, Focus, Actor, Original, Conflicts, Replay> PostgresFact<Row, Focus, Actor, Original, Conflicts, Replay> {
    pub fn failure_weight(&self) -> Option<FailureWeight> {
        let Self::PostgresLog(row) = self else { return None };
        family_knowledge::server_log::words::incident_weight(row)
    }

    pub fn settings_read(&self) -> Option<&PostgresSettingsRead> {
        if let Self::SettingsRead(read) = self { Some(read) } else { None }
    }

    pub fn multixact_age(&self) -> Option<&FreezeAge> {
        if let Self::MultixactFreezeAge(age) = self { Some(age) } else { None }
    }

    pub fn recorded_failure(&self) -> Option<RecordedFailure<'_>> {
        let Self::PostgresLog(row) = self else { return None };
        Some(family_knowledge::server_log::words::recorded_failure(row))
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
            // A replication slot holds back every database of the server.
            Self::RetentionRead(_) => Some((RetentionCoverage::SOURCE, MeasurementScope::Server)),
            _ => None,
        }
    }

    pub fn retention(&self) -> Option<&RetentionSnapshot> {
        if let Self::RetentionRead(read) = self { Some(read) } else { None }
    }

    pub(crate) fn published_snapshot<'a, D: Serialize>(
        &'a self,
        snapshot: &'a StateSnapshotDescription<D>,
    ) -> Option<impl Serialize + 'a> {
        let Self::TimescaleJobsScope { metadata } = self else { return None };
        Some(PublishedSnapshot::Jobs { snapshot, metadata })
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

    pub fn subscription_writers(&self) -> Option<&SubscriptionWriters> {
        if let Self::SubscriptionWriters(writers) = self { Some(writers) } else { None }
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

    pub(crate) fn collect_maintenance_limitations<'a>(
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

    pub fn native_failure_buffer(
        &self,
    ) -> Option<culprit_check_kit::sections::failures::FailureView<'_, PostgresLogFailureObservation>> {
        let Self::LogFailures(buffer) = self else { return None };
        Some(family_knowledge::server_log::words::view(buffer))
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

impl<
    Row,
    Focus,
    N: HostSession,
    L: ActivityLock,
    Conflicts: RecoveryConflicts + 'static,
    Replay: RecoveryReplay + 'static,
> FactOf<Row, Focus, N, L, Conflicts, Replay>
{
    pub fn recovery_window(
        &self,
    ) -> Option<culprit_protocol::secondary_recovery::RecoveryWindow<'_, ActivityRequestFocus<RequestPoint<N, L>>>>
    {
        let Self::ReadableSecondaryRecovery(point) = self else { return None };
        point.verified_window()
    }

    pub fn record_definitions<'a>(&'a self, fields: &mut DefinitionFields<'a, '_>) {
        if let Some(row) = self.read_row() {
            return row.record_texts(fields);
        }
        match self {
            facts_of_reads!() => {}
            Self::PostgresLog(value) => {
                fields.add(culprit_protocol::DefinitionContentKind::Sql, "statement", &value.statement);
            }
            // A row without a statement.
            Self::BlockingMaintenanceProgress(_) => {}
            // Whole reads belong to a scan. The archive takes their rows one by one.
            Self::SettingsRead(_)
            | Self::MultixactFreezeAge(_)
            | Self::TimescaleJobs { .. }
            | Self::LogFailures(_)
            | Self::RetentionRead(_)
            | Self::MaintenanceProgressRead(_) => {}
            // What a read was asked.
            Self::SourceQuestion(_) | Self::ReadableSecondaryRecoveryScope | Self::TimescaleJobsScope { .. } => {}
        }
    }
}

impl<
    Row,
    Focus,
    N: HostSession,
    L: ActivityLock,
    Conflicts: RecoveryConflicts + 'static,
    Replay: RecoveryReplay + 'static,
> culprit_protocol::SamplePayload for FactOf<Row, Focus, N, L, Conflicts, Replay>
{
    fn sample_scope(&self) -> MeasurementScope {
        match (self, self.read_row()) {
            (_, Some(row)) => row.scope(),
            (Self::PostgresLog(_), None) => MeasurementScope::Server,
            _ => MeasurementScope::Database,
        }
    }

    fn valid_sample_from(&self, source: &str) -> bool {
        let is_own = match self {
            Self::PostgresLog(failure) => return failure.is_valid(),
            // One read brings these rows from several sources, and each row is of one of them.
            Self::Retention(holder) => holder.source == source,
            Self::RetentionCoverage(_) => source == RetentionCoverage::SOURCE,
            Self::TimescaleJobState(_) => source == TIMESCALE_JOBS_SOURCE,
            Self::TimescaleJobRun(_) => source == TIMESCALE_JOB_RUNS_SOURCE,
            Self::TimescaleContinuousAggregate(_) => source == TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE,
            Self::MaintenanceProgress(point) => point.work.matches_source(source),
            _ => true,
        };
        is_own && self.is_read_from(source)
    }

    fn matches_sample_key(&self, key: &str) -> bool {
        match self {
            Self::PostgresLog(failure) => failure.key().is_ok_and(|own| own == key),
            _ => self.is_read_as(key),
        }
    }

    fn is_named_by_its_read(&self) -> bool {
        false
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

    /// One read brings rows of several sources. Under the name of another one a row would count in the wrong list.
    #[tokio::test]
    async fn a_row_of_a_read_with_several_sources_belongs_to_one_of_them() {
        use crate::timescale::jobs::{acquisition::JobValue, test_support};
        use crate::transaction_metadata::test_support::request::Fact;
        use culprit_protocol::SamplePayload;
        let mut jobs = test_support::captured().await;
        test_support::add_aggregate(&mut jobs);
        let slot = crate::own_cleanup::tests::slot("orders", "42");
        let coverage = crate::retention::read::coverage(false);
        let mut rows = vec![
            (slot.source.clone(), Fact::Retention(Box::new(slot))),
            (RetentionCoverage::SOURCE.to_owned(), Fact::RetentionCoverage(Box::new(coverage))),
        ];
        rows.extend(jobs.observations.into_iter().map(|row| {
            let (source, row) = match row.into_parts().1 {
                JobValue::State(row) => (TIMESCALE_JOBS_SOURCE, Fact::TimescaleJobState(row)),
                JobValue::Run(row) => (TIMESCALE_JOB_RUNS_SOURCE, Fact::TimescaleJobRun(row)),
                JobValue::Aggregate(row) => {
                    (TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, Fact::TimescaleContinuousAggregate(row))
                }
            };
            (source.to_owned(), row)
        }));
        let sources: std::collections::BTreeSet<_> = rows.iter().map(|(source, _)| source).collect();
        assert_eq!(sources.len(), 5, "{sources:?}");
        for (own, row) in &rows {
            for source in &sources {
                assert_eq!(row.valid_sample_from(source), *source == own, "a row of {own} as one of {source}");
            }
        }
    }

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
}
