//! PostgreSQL and TimescaleDB keyless redaction and sensitive-identity traversal for engine-owned telemetry facts.

use culprit_model::redact::{ReplicaStatuses, redact_resource_identity, visit_if_path, visit_resource_identity};
use culprit_model::resources::ReplicaRole;
use culprit_model::{NativeIdentity, Result, SensitiveKind, StampLookup, error_detail::CollectionStop, message};
use culprit_protocol::redact::{FactShareDisposition, redact_read_context, visit_read_context};

use crate::facts::PostgresFact;
use crate::native_failures::log::PostgresLogFailuresSnapshot;
use crate::timescale::jobs::evidence::{
    SchedulerRow, TIMESCALE_JOBS_SOURCE, TimescaleContinuousAggregate, TimescaleJobLastRun, TimescaleJobPoint,
    TimescaleJobProcedure, TimescaleJobRun, TimescaleJobState, TimescaleJobsSnapshot, TimescaleReportedJobState,
};

pub fn replica_statuses(role: ReplicaRole) -> ReplicaStatuses {
    match role {
        ReplicaRole::Slot => ReplicaStatuses {
            states: &[],
            sync_modes: &["logical", "physical"],
            wal_states: &["reserved", "extended", "unreserved", "lost"],
        },
        ReplicaRole::Replica | ReplicaRole::ThisServer => ReplicaStatuses {
            states: &[
                "startup",
                "catchup",
                "streaming",
                "backup",
                "stopping",
                "starting",
                "waiting",
                "restarting",
                "stopped",
            ],
            sync_modes: &["async", "potential", "sync", "quorum"],
            wal_states: &[],
        },
    }
}

impl<Row, Focus, Actor, Original, Conflicts, Replay> PostgresFact<Row, Focus, Actor, Original, Conflicts, Replay> {
    /// Complete reads are evidence of their own. A shared report keeps them with their receipts.
    pub fn snapshot_disposition(&self) -> FactShareDisposition {
        match self {
            Self::SettingsRead(_)
            | Self::MultixactFreezeAge(_)
            | Self::TimescaleJobs { .. }
            | Self::LogFailures(_)
            | Self::MaintenanceProgressRead(_) => FactShareDisposition::Keep,
            // The collector's rows. A scan holds the same cleanup holders in its own read.
            Self::Retention(_)
            | Self::RetentionCoverage(_)
            | Self::PostgresTransactionMetadata(_)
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

    pub fn visit_sensitive(&self, visit: &mut dyn FnMut(SensitiveKind, &str))
    where
        Row: SchedulerRow,
    {
        match self {
            Self::TimescaleJobs { snapshot, .. } => visit_scheduler_snapshot(snapshot, visit),
            Self::LogFailures(evidence) => visit_log_failures(evidence, visit),
            _ => {}
        }
    }

    pub fn redact_for_sharing(
        &mut self,
        source: &mut culprit_protocol::ObservedSourceId,
        lookup: &StampLookup<'_>,
        source_label: impl FnOnce(&str) -> String,
    ) -> FactShareDisposition
    where
        Row: SharedSchedulerRow,
    {
        match self {
            Self::SettingsRead(read) => read.redact_for_sharing(),
            Self::TimescaleJobs { snapshot, read_complete } => {
                if redact_scheduler_snapshot(snapshot, *read_complete, lookup).is_err() {
                    return FactShareDisposition::DropAndRecordUnavailable {
                        order: 3,
                        source: TIMESCALE_JOBS_SOURCE,
                        message: message!("view.jobs.invalid"),
                    };
                }
                *source = TIMESCALE_JOBS_SOURCE.into();
            }
            Self::LogFailures(evidence) => {
                evidence.source = source_label(&evidence.source);
                redact_log_failures(evidence, lookup);
            }
            // Ages of a database or a table, and progress that the host redacts with its own request types.
            Self::MultixactFreezeAge(_) | Self::MaintenanceProgressRead(_) => {}
            // They left the report before (`snapshot_disposition`).
            Self::Retention(_)
            | Self::RetentionCoverage(_)
            | Self::PostgresTransactionMetadata(_)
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

    pub fn maintenance_statement(&self) -> Option<&NativeIdentity> {
        match self {
            Self::MaintenanceProgress(point) => point.statement.as_ref(),
            _ => None,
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
    pub fn redact_scheduler_point(&mut self, lookup: &StampLookup<'_>) -> Result<String> {
        match self {
            Self::TimescaleJobState(point) => redact_timescale_job_state(point, lookup),
            Self::TimescaleJobRun(point) => redact_timescale_job_run(point, lookup),
            Self::TimescaleContinuousAggregate(point) => redact_timescale_continuous_aggregate(point, lookup),
            _ => Err(CollectionStop::InvalidPage.error()),
        }
    }
}

/// A host wrapper binds the native point and its key to a single observation.
pub trait SharedSchedulerRow: SchedulerRow {
    fn redact_scheduler_row(&mut self, lookup: &StampLookup<'_>) -> Result<()>;
}

pub fn visit_scheduler_snapshot<Row: SchedulerRow>(
    snapshot: &TimescaleJobsSnapshot<Row>,
    visit: &mut dyn FnMut(SensitiveKind, &str),
) {
    visit_read_context(&snapshot.context, visit);
    for row in &snapshot.observations {
        match row.scheduler_point() {
            Some((_, _, TimescaleJobPoint::State(point))) => visit_timescale_job_state(point, visit),
            Some((_, _, TimescaleJobPoint::Run(point))) => visit_timescale_job_run(point, visit),
            Some((_, _, TimescaleJobPoint::Aggregate(point))) => visit_timescale_continuous_aggregate(point, visit),
            None => {}
        }
    }
}

/// A rewritten key must never repair an invalid input or leave a stale key behind.
pub fn redact_scheduler_snapshot<Row: SharedSchedulerRow>(
    snapshot: &mut TimescaleJobsSnapshot<Row>,
    read_complete: bool,
    lookup: &StampLookup<'_>,
) -> Result<()> {
    if !snapshot.is_valid_read(read_complete) {
        return Err(CollectionStop::InvalidPage.error());
    }
    redact_read_context(&mut snapshot.context, lookup);
    for row in &mut snapshot.observations {
        row.redact_scheduler_row(lookup)?;
    }
    snapshot.is_valid_read(read_complete).then_some(()).ok_or_else(|| CollectionStop::InvalidPage.error())
}

pub fn visit_timescale_job_state(point: &TimescaleJobState, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    visit(SensitiveKind::LoginName, &point.owner);
    visit_if_path(&point.procedure.schema, visit);
    visit_if_path(&point.procedure.name, visit);
    if let Some(check) = &point.configuration_check {
        visit_if_path(&check.schema, visit);
        visit_if_path(&check.name, visit);
    }
    if let Some(object) = &point.hypertable {
        visit_if_path(&object.schema, visit);
        visit_if_path(&object.name, visit);
    }
    if let Some(statistics) = &point.statistics {
        if let Some(TimescaleReportedJobState::Unknown { native }) = &statistics.reported_job_state {
            visit(SensitiveKind::NativeState, native);
        }
        if let Some(TimescaleJobLastRun::Unknown { native }) = &statistics.last_run_status {
            visit(SensitiveKind::NativeState, native);
        }
    }
}

pub fn redact_timescale_job_state(point: &mut TimescaleJobState, lookup: &StampLookup<'_>) -> Result<String> {
    point.owner = lookup.mask(SensitiveKind::LoginName, &point.owner);
    redact_procedure(&mut point.procedure, lookup);
    if let Some(check) = &mut point.configuration_check {
        redact_procedure(check, lookup);
    }
    if let Some(object) = &mut point.hypertable {
        redact_procedure(object, lookup);
    }
    if let Some(statistics) = &mut point.statistics {
        if let Some(TimescaleReportedJobState::Unknown { native }) = &mut statistics.reported_job_state {
            *native = lookup.mask(SensitiveKind::NativeState, native);
        }
        if let Some(TimescaleJobLastRun::Unknown { native }) = &mut statistics.last_run_status {
            *native = lookup.mask(SensitiveKind::NativeState, native);
        }
    }
    point.key()
}

pub fn visit_timescale_job_run(point: &TimescaleJobRun, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    if let Some(reported) = &point.procedure {
        visit_if_path(&reported.label.schema, visit);
        visit_if_path(&reported.label.name, visit);
    }
}

pub fn redact_timescale_job_run(point: &mut TimescaleJobRun, lookup: &StampLookup<'_>) -> Result<String> {
    if let Some(reported) = &mut point.procedure {
        redact_procedure(&mut reported.label, lookup);
    }
    point.key()
}

pub fn visit_timescale_continuous_aggregate(
    point: &TimescaleContinuousAggregate,
    visit: &mut dyn FnMut(SensitiveKind, &str),
) {
    visit(SensitiveKind::LoginName, &point.owner);
    for relation in [&point.view, &point.source_hypertable, &point.materialization_hypertable] {
        visit_if_path(&relation.schema, visit);
        visit_if_path(&relation.name, visit);
    }
}

pub fn redact_timescale_continuous_aggregate(
    point: &mut TimescaleContinuousAggregate,
    lookup: &StampLookup<'_>,
) -> Result<String> {
    point.owner = lookup.mask(SensitiveKind::LoginName, &point.owner);
    for relation in [&mut point.view, &mut point.source_hypertable, &mut point.materialization_hypertable] {
        relation.schema = lookup.mask_if_path(&relation.schema);
        relation.name = lookup.mask_if_path(&relation.name);
    }
    point.key()
}

pub fn redact_log_failures(evidence: &mut PostgresLogFailuresSnapshot, lookup: &StampLookup<'_>) {
    evidence.redact_for_sharing();
    if let Some(resource) = &mut evidence.resource {
        redact_resource_identity(resource, lookup);
    }
}

pub fn visit_log_failures(evidence: &PostgresLogFailuresSnapshot, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    visit(SensitiveKind::SourceName, &evidence.source);
    if let Some(resource) = &evidence.resource {
        visit_resource_identity(resource, visit);
    }
}

fn redact_procedure(value: &mut TimescaleJobProcedure, lookup: &StampLookup<'_>) {
    value.schema = lookup.mask_if_path(&value.schema);
    value.name = lookup.mask_if_path(&value.name);
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use culprit_model::{NativeIdentity, RedactionStamps, RedactionToken, SharedResourceIdentity, SharedResourceKind};

    use super::*;
    use crate::timescale::jobs::evidence::{TimescaleJobStatistics, TimescaleRelationLabel};

    fn stamps_for(visit_fn: impl FnOnce(&mut dyn FnMut(SensitiveKind, &str))) -> RedactionStamps {
        let mut entries = BTreeMap::new();
        let mut next = 0u64;
        visit_fn(&mut |kind, raw| {
            entries.entry((kind, raw.to_owned())).or_insert_with(|| {
                next += 1;
                RedactionToken::parse(&format!("redacted-{next:064x}")).unwrap()
            });
        });
        RedactionStamps::from_entries(entries)
    }

    #[test]
    fn a_shared_timescale_job_and_aggregate_keep_their_names_and_states() {
        let mut state = TimescaleJobState {
            position: 1,
            observed_at: "2026-01-01T00:00:00Z".into(),
            job_id: "1001".into(),
            procedure: TimescaleJobProcedure { schema: "public".into(), name: "/private/proc".into() },
            owner: "private_role".into(),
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
        let stamps = stamps_for(|visit| {
            visit_timescale_job_state(&state, visit);
            visit_timescale_continuous_aggregate(&cagg, visit);
        });
        let (job, aggregate) = (state.clone(), cagg.clone());
        let state_key = redact_timescale_job_state(&mut state, &stamps.lookup()).unwrap();
        let cagg_key = redact_timescale_continuous_aggregate(&mut cagg, &stamps.lookup()).unwrap();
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
        let stamps = stamps_for(|visit| visit_log_failures(&failures, visit));
        let named = failures.resource.clone();
        assert!(named.is_some());
        redact_log_failures(&mut failures, &stamps.lookup());
        assert_eq!(failures.resource, named);
    }
}
