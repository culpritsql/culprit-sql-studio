//! What a shared copy of PostgreSQL's and TimescaleDB's own facts says.

use culprit_model::redact::redact_resource_identity;
use culprit_model::{NativeIdentity, Result, error_detail::CollectionStop, hide_secrets, message};
use culprit_protocol::redact::{FactShareDisposition, redact_read_context};

use crate::facts::{
    PostgresFact,
    rows::{FactIn, OwnRow},
};
use crate::native_failures::PostgresLogFailuresSnapshot;
use crate::retention::RetentionCoverage;
use crate::timescale::jobs::evidence::{
    SchedulerRow, TIMESCALE_JOBS_SOURCE, TimescaleContinuousAggregate, TimescaleJobLastRun, TimescaleJobPoint,
    TimescaleJobProcedure, TimescaleJobRun, TimescaleJobState, TimescaleJobsSnapshot, TimescaleReportedJobState,
};

impl<Row, Focus, Actor, Original, Conflicts, Replay> PostgresFact<Row, Focus, Actor, Original, Conflicts, Replay> {
    /// Complete reads are evidence of their own. A shared report keeps them with their receipts.
    pub fn snapshot_disposition(&self) -> FactShareDisposition {
        match self {
            Self::SettingsRead(_)
            | Self::MultixactFreezeAge(_)
            | Self::TimescaleJobs { .. }
            | Self::LogFailures(_)
            | Self::RetentionRead(_)
            | Self::MaintenanceProgressRead(_) => FactShareDisposition::Keep,
            // The collector's rows. A scan holds the same cleanup holders in its own read.
            Self::Retention(_)
            | Self::RetentionCoverage(_)
            | Self::PostgresTransactionMetadata(_)
            | Self::SubscriptionWriters(_)
            | Self::SourceQuestion(_)
            | Self::ReadableSecondaryRecoveryScope
            | Self::PostgresLog(_)
            | Self::TimescaleJobState(_)
            | Self::TimescaleJobRun(_)
            | Self::TimescaleContinuousAggregate(_)
            | Self::ReadableSecondaryRecovery(_)
            | Self::CurrentRequestWork(_)
            | Self::MaintenanceProgress(_)
            | Self::BlockingMaintenanceProgress(_)
            | Self::TimescaleJobsScope { .. } => FactShareDisposition::OutsideSnapshot,
        }
    }

    /// `database` is the one that the report is about.
    pub fn redact_for_sharing(
        &mut self,
        database: &str,
        source: &mut culprit_protocol::ObservedSourceId,
    ) -> FactShareDisposition
    where
        Row: SharedSchedulerRow,
    {
        match self {
            Self::SettingsRead(read) => read.redact_for_sharing(),
            Self::TimescaleJobs { snapshot, read_complete } => {
                if redact_scheduler_snapshot(snapshot, *read_complete).is_err() {
                    return FactShareDisposition::DropAndRecordUnavailable {
                        order: 3,
                        source: TIMESCALE_JOBS_SOURCE,
                        message: message!("view.jobs.invalid"),
                    };
                }
                *source = TIMESCALE_JOBS_SOURCE.into();
            }
            Self::LogFailures(evidence) => {
                hide_secrets([&mut evidence.source]);
                redact_log_failures(evidence);
            }
            Self::RetentionRead(read) => {
                if read.share_for_database(database).is_err() {
                    return FactShareDisposition::DropAndRecordUnavailable {
                        order: 4,
                        source: RetentionCoverage::SOURCE,
                        message: message!("view.cleanup.invalid"),
                    };
                }
            }
            // Ages of a database or a table, and progress that the host redacts with its own request types.
            Self::MultixactFreezeAge(_) | Self::MaintenanceProgressRead(_) => {}
            // They left the report before (`snapshot_disposition`).
            Self::Retention(_)
            | Self::RetentionCoverage(_)
            | Self::PostgresTransactionMetadata(_)
            | Self::SubscriptionWriters(_)
            | Self::SourceQuestion(_)
            | Self::ReadableSecondaryRecoveryScope
            | Self::PostgresLog(_)
            | Self::TimescaleJobState(_)
            | Self::TimescaleJobRun(_)
            | Self::TimescaleContinuousAggregate(_)
            | Self::ReadableSecondaryRecovery(_)
            | Self::CurrentRequestWork(_)
            | Self::MaintenanceProgress(_)
            | Self::BlockingMaintenanceProgress(_)
            | Self::TimescaleJobsScope { .. } => return FactShareDisposition::OutsideSnapshot,
        }
        FactShareDisposition::Keep
    }

    pub fn redact_sample(&mut self, mut actor: impl FnMut(&mut Actor), original: impl FnOnce(&mut Original)) {
        match self {
            Self::PostgresLog(observation) => observation.redact(),
            Self::PostgresTransactionMetadata(point) => {
                for row in &mut point.caches {
                    actor(&mut row.actor);
                }
            }
            Self::SubscriptionWriters(writers) => writers.redact(culprit_postgres_portable::PROFILE.grammar()),
            Self::ReadableSecondaryRecovery(point) => original(&mut point.focus),
            Self::CurrentRequestWork(observation) => observation.redact(),
            // Names, IDs, states, clocks and counts. A holder's client name lost its passwords when it was read.
            Self::Retention(_)
            | Self::RetentionCoverage(_)
            | Self::TimescaleJobState(_)
            | Self::TimescaleJobRun(_)
            | Self::TimescaleContinuousAggregate(_)
            | Self::MaintenanceProgress(_)
            | Self::BlockingMaintenanceProgress(_) => {}
            // What a read was asked.
            Self::SourceQuestion(_) | Self::ReadableSecondaryRecoveryScope | Self::TimescaleJobsScope { .. } => {}
            // Whole reads belong to a scan. The archive takes their rows one by one.
            Self::SettingsRead(_)
            | Self::MultixactFreezeAge(_)
            | Self::TimescaleJobs { .. }
            | Self::LogFailures(_)
            | Self::RetentionRead(_)
            | Self::MaintenanceProgressRead(_) => {}
        }
    }

    pub fn redact_maintenance_statement(&mut self, redact: impl FnOnce(&mut NativeIdentity)) {
        if let Self::MaintenanceProgress(point) = self
            && let Some(statement) = &mut point.statement
        {
            redact(statement);
        }
    }

    pub fn as_scheduler_point(&self) -> Option<TimescaleJobPoint<'_>> {
        match self {
            Self::TimescaleJobState(point) => Some(TimescaleJobPoint::State(point)),
            Self::TimescaleJobRun(point) => Some(TimescaleJobPoint::Run(point)),
            Self::TimescaleContinuousAggregate(point) => Some(TimescaleJobPoint::Aggregate(point)),
            _ => None,
        }
    }

    /// The wrapper must replace the key with the key of this exact projected point.
    pub fn redact_scheduler_point(&mut self) -> Result<String> {
        match self {
            Self::TimescaleJobState(point) => redact_timescale_job_state(point),
            Self::TimescaleJobRun(point) => redact_timescale_job_run(point),
            Self::TimescaleContinuousAggregate(point) => redact_timescale_continuous_aggregate(point),
            _ => Err(CollectionStop::InvalidPage.error()),
        }
    }
}

/// A row of the scheduler whose names a shared copy can hide.
pub trait SharedSchedulerRow: SchedulerRow {
    fn redact_scheduler_row(&mut self) -> Result<()>;
}

impl<Row: OwnRow> SharedSchedulerRow for Row {
    fn redact_scheduler_row(&mut self) -> Result<()> {
        let own: Option<&mut FactIn<Row>> = self.lend_mut();
        let key = own.ok_or_else(|| CollectionStop::InvalidPage.error())?.redact_scheduler_point()?;
        self.rename(key);
        Ok(())
    }
}

/// A rewritten key must never repair an invalid input or leave a stale key behind.
pub fn redact_scheduler_snapshot<Row: SharedSchedulerRow>(
    snapshot: &mut TimescaleJobsSnapshot<Row>,
    read_complete: bool,
) -> Result<()> {
    if !snapshot.is_valid_read(read_complete) {
        return Err(CollectionStop::InvalidPage.error());
    }
    redact_read_context(&mut snapshot.context);
    for row in &mut snapshot.observations {
        row.redact_scheduler_row()?;
    }
    snapshot.is_valid_read(read_complete).then_some(()).ok_or_else(|| CollectionStop::InvalidPage.error())
}

pub fn redact_timescale_job_state(point: &mut TimescaleJobState) -> Result<String> {
    hide_secrets([&mut point.owner]);
    redact_procedure(&mut point.procedure);
    if let Some(check) = &mut point.configuration_check {
        redact_procedure(check);
    }
    if let Some(object) = &mut point.hypertable {
        redact_procedure(object);
    }
    if let Some(statistics) = &mut point.statistics {
        if let Some(TimescaleReportedJobState::Unknown { native }) = &mut statistics.reported_job_state {
            hide_secrets([native]);
        }
        if let Some(TimescaleJobLastRun::Unknown { native }) = &mut statistics.last_run_status {
            hide_secrets([native]);
        }
    }
    point.key()
}

pub fn redact_timescale_job_run(point: &mut TimescaleJobRun) -> Result<String> {
    if let Some(reported) = &mut point.procedure {
        redact_procedure(&mut reported.label);
    }
    point.key()
}

pub fn redact_timescale_continuous_aggregate(point: &mut TimescaleContinuousAggregate) -> Result<String> {
    hide_secrets([&mut point.owner]);
    for relation in [&mut point.view, &mut point.source_hypertable, &mut point.materialization_hypertable] {
        hide_secrets([&mut relation.schema, &mut relation.name]);
    }
    point.key()
}

pub fn redact_log_failures(evidence: &mut PostgresLogFailuresSnapshot) {
    evidence.redact_for_sharing();
    if let Some(resource) = &mut evidence.resource {
        redact_resource_identity(resource);
    }
}

fn redact_procedure(value: &mut TimescaleJobProcedure) {
    hide_secrets([&mut value.schema, &mut value.name]);
}

#[cfg(test)]
mod tests {
    use culprit_model::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};

    use super::*;
    use crate::timescale::jobs::evidence::{TimescaleJobStatistics, TimescaleRelationLabel};

    #[test]
    fn a_shared_timescale_job_and_aggregate_keep_their_names_and_states() {
        let mut state = TimescaleJobState {
            position: 1,
            observed_at: "2026-01-01T00:00:00Z".into(),
            job_id: "1001".into(),
            procedure: TimescaleJobProcedure { schema: "public".into(), name: "/private/proc".into() },
            owner: "private_role".into(),
            runs_shown: true,
            scheduled: true,
            schedule_interval: "00:05:00".into(),
            max_runtime: "00:00:00".into(),
            max_retries: "-1".into(),
            retry_period: "00:05:00".into(),
            fixed_schedule: Some(true),
            configuration_check: None,
            initial_start: None,
            next_start: None,
            hypertable: None,
            statistics: Some(TimescaleJobStatistics {
                reported_job_state: Some(TimescaleReportedJobState::Unknown { native: "custom_state".into() }),
                last_run_status: Some(TimescaleJobLastRun::Unknown { native: "custom_status".into() }),
                last_run_started_at: None,
                last_successful_finish: None,
                last_run_finished_at: None,
                next_start: None,
                last_run_duration: None,
                total_runs: Some("5".into()),
                total_successes: Some("4".into()),
                total_failures: Some("1".into()),
            }),
        };
        let mut cagg = TimescaleContinuousAggregate {
            position: 1,
            observed_at: "2026-01-01T00:00:00Z".into(),
            view: TimescaleRelationLabel { schema: "public".into(), name: "hourly_metrics".into() },
            source_hypertable: TimescaleRelationLabel { schema: "public".into(), name: "raw_metrics".into() },
            materialization_hypertable: TimescaleRelationLabel {
                schema: "_timescaledb_internal".into(),
                name: "/private/mat_hypertable".into(),
            },
            owner: "private_role".into(),
            materialized_only: false,
            compression_enabled: false,
            granular_refresh_enabled: None,
            materialization: None,
        };
        let (job, aggregate) = (state.clone(), cagg.clone());
        let state_key = redact_timescale_job_state(&mut state).unwrap();
        let cagg_key = redact_timescale_continuous_aggregate(&mut cagg).unwrap();
        assert_eq!((state_key, &state), (job.key().unwrap(), &job));
        assert_eq!((cagg_key, &cagg), (aggregate.key().unwrap(), &aggregate));
    }

    #[test]
    fn shared_log_failures_name_the_server_they_come_from() {
        let mut failures = PostgresLogFailuresSnapshot::from_observations(
            "postgres-log".into(),
            "2026-01-01T00:00:00Z".into(),
            "2026-01-01T00:05:00Z".into(),
            Some(SharedResourceIdentity {
                engine: crate::ID,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("cluster-private"),
                native: NativeIdentity::new("host-private"),
            }),
            Vec::new(),
        )
        .unwrap();
        let named = failures.resource.clone();
        assert!(named.is_some());
        redact_log_failures(&mut failures);
        assert_eq!(failures.resource, named);
    }
}
