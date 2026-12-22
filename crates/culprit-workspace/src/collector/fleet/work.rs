use super::{
    admission::AdmittedBackend,
    history,
    journal::FleetJournal,
    scheduler::{FocusedJob, HistoryLane, Job, Outcome, recorded_cost, state_failed},
    storage::CaptureStorage,
    windows,
};
use crate::collector::capture::CaptureResult;
use chrono::{DateTime, Utc};
use culprit_core::telemetry::*;
use culprit_model::error_detail::{CollectionStop, OutboxProblem};
use culprit_model::locate_error;
use culprit_model::{Error, ErrorCode, ErrorDetail, Result};
use culprit_protocol::{
    CollectionStatus, CollectionTarget, FleetCollectionEvent, FleetWork, SourceWorkState, TelemetryRange,
};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

mod progress;
use progress::Refusal;

#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub(super) target: Option<CollectionTarget>,
    pub(super) last_until: Option<String>,
    pub(super) pending: Option<CollectionRequest>,
    pub(super) pending_gap: Option<TelemetryRange>,
    pub(super) history: Option<history::Scan>,
    pub(super) recent: history::Reconciliations,
}
pub(super) struct WorkResult {
    pub event: FleetCollectionEvent,
    pub source: Option<CollectionDescription>,
    pub outcome: Outcome,
    pub cost: culprit_protocol::read_metrics::ReadCost,
    pub pause_all: bool,
}
pub(super) struct WorkIdentity<'a> {
    target: &'a str,
    connection: &'a str,
    schedule: &'a str,
}
impl<'a> From<&'a Job> for WorkIdentity<'a> {
    fn from(job: &'a Job) -> Self {
        Self { target: &job.target, connection: &job.connection, schedule: &job.schedule.id }
    }
}
impl<'a> From<&'a FocusedJob> for WorkIdentity<'a> {
    fn from(job: &'a FocusedJob) -> Self {
        Self { target: &job.target, connection: &job.connection, schedule: &job.recipe_id }
    }
}
pub(super) async fn execute(
    backend: &AdmittedBackend<'_>,
    journal: &FleetJournal,
    storage: &mut CaptureStorage<'_, NativeRange>,
    job: &Job,
    cancellation: &CancellationToken,
    now: DateTime<Utc>,
) -> Result<WorkResult> {
    let mut checkpoint = journal.load(&job.key).await?;
    if (matches!(job.schedule.collection, ScheduledCollection::QueryHistory { .. }) && checkpoint.pending.is_some())
        || (!matches!(job.schedule.collection, ScheduledCollection::QueryHistory { .. })
            && checkpoint.history.is_some())
    {
        return Err(locate_error!(state_failed()));
    }
    if let ScheduledCollection::QueryHistory { lookback_seconds, reconcile_seconds } = job.schedule.collection {
        return history::step(
            backend,
            journal,
            storage,
            job,
            cancellation,
            &mut checkpoint,
            history::Policy {
                now,
                lookback_seconds: if job.lane == HistoryLane::Current { reconcile_seconds } else { lookback_seconds },
                until_age_seconds: if job.lane == HistoryLane::Backfill { reconcile_seconds } else { 0 },
                reconcile_seconds,
            },
        )
        .await;
    }
    let (request, gap) = windows::request(&job.schedule, &job.subject, &checkpoint, now)?;
    // A restart before progress commits must dispatch exactly this request, including the original gap.
    checkpoint.pending = Some(request.clone());
    checkpoint.pending_gap = gap.clone();
    journal.save(&job.key, &checkpoint).await?;
    let capture = match backend.capture(&job.connection, request, storage.outbox, cancellation).await {
        Ok(capture) => capture,
        Err(error) => return capture_failure(job, error, gap, backend.source_work()),
    };
    let progress = match checkpoint.after_capture(job, &capture.manifest, now) {
        Ok(progress) => progress,
        Err(Refusal::Capture(error)) => return failure(job, FleetWork::Capture, error, gap),
        Err(Refusal::Checkpoint(error)) => return Err(error),
    };
    let on_complete = progress.on_complete();
    journal.save_progress(&job.key, &progress.next, progress.durable_gaps).await?;
    completed_for(job.into(), capture, backend.source_work(), progress.event_gap, on_complete)
}

impl Checkpoint {
    pub fn pin_target(&mut self, target: &CollectionTarget) -> Result<()> {
        let current = target.telemetry_id()?;
        let previous = self.target.as_ref().map(CollectionTarget::telemetry_id).transpose()?;
        if previous.is_some_and(|before| before != current) {
            return Err(locate_error!(Error::invalid(culprit_model::t!("fleet.assignment_changed"))));
        }
        self.target = Some(target.clone());
        Ok(())
    }
}

pub(super) fn completed_for(
    identity: WorkIdentity<'_>,
    capture: CaptureResult,
    source_work: SourceWorkState,
    gap: Option<TelemetryRange>,
    on_complete: Outcome,
) -> Result<WorkResult> {
    let CaptureResult { manifest, diagnostic } = capture;
    if manifest.status == CollectionStatus::Incomplete(CollectionStop::CancellationUnconfirmed) {
        return Err(locate_error!(CollectionStop::CancellationUnconfirmed.error()));
    }
    let error_code = manifest.files.iter().find(|file| file.status == manifest.status).and_then(|file| file.error_code);
    let outcome = match manifest.status {
        CollectionStatus::Complete => on_complete,
        CollectionStatus::Incomplete(stopped) => retry_outcome(stopped, error_code, Some(source_work)),
    };
    let cost = recorded_cost(&manifest);
    let native_coverage = manifest
        .description
        .as_ref()
        .map(|description| description.observation.native_coverage_state())
        .transpose()?
        .flatten()
        .map(|coverage| {
            if manifest.status != CollectionStatus::Complete
                && matches!(coverage, culprit_model::SourceState::Collected | culprit_model::SourceState::Empty)
            {
                culprit_model::SourceState::Partial
            } else {
                coverage
            }
        });
    let diagnostic = diagnostic.filter(|_| manifest.status != CollectionStatus::Complete).map(|value| *value);
    Ok(WorkResult {
        source: manifest.description,
        event: FleetCollectionEvent {
            target: identity.target.into(),
            connection: identity.connection.into(),
            schedule: identity.schedule.into(),
            work: FleetWork::Capture,
            status: manifest.status,
            native_coverage,
            capture: Some(manifest.capture),
            error_code,
            diagnostic,
            gap,
        },
        outcome,
        cost,
        pause_all: false,
    })
}
pub(super) fn failure(job: &Job, work: FleetWork, error: Error, gap: Option<TelemetryRange>) -> Result<WorkResult> {
    failure_for(job.into(), work, error, gap, None)
}
pub(super) fn capture_failure(
    job: &Job,
    error: Error,
    gap: Option<TelemetryRange>,
    source_work: SourceWorkState,
) -> Result<WorkResult> {
    failure_for(job.into(), FleetWork::Capture, error, gap, Some(source_work))
}
pub(super) fn failure_for(
    identity: WorkIdentity<'_>,
    work: FleetWork,
    error: Error,
    gap: Option<TelemetryRange>,
    source_work: Option<SourceWorkState>,
) -> Result<WorkResult> {
    if error.detail == Some(ErrorDetail::CollectionStopped(CollectionStop::CancellationUnconfirmed))
        && error.diagnostic().is_some()
    {
        return Err(CollectionStop::CancellationUnconfirmed.error().with_diagnostic_from(&error));
    }
    if matches!(source_work, Some(SourceWorkState::Active | SourceWorkState::Unconfirmed))
        || matches!(error.detail, Some(ErrorDetail::CollectionStopped(CollectionStop::CancellationUnconfirmed)))
        || error.code == ErrorCode::Timeout
            && error.detail != Some(ErrorDetail::CollectionStopped(CollectionStop::TimedOut))
            && !matches!(source_work, Some(SourceWorkState::NotStarted | SourceWorkState::Quiescent))
    {
        return Err(locate_error!(CollectionStop::CancellationUnconfirmed.error()));
    }
    if let Some(ErrorDetail::Outbox(problem)) = error.detail
        && problem != OutboxProblem::Capacity
    {
        return Err(error);
    }
    let stopped = CollectionStop::from_error(&error);
    let outcome = retry_outcome(stopped, Some(error.code), source_work);
    Ok(WorkResult {
        source: None,
        event: FleetCollectionEvent {
            target: identity.target.into(),
            connection: identity.connection.into(),
            schedule: identity.schedule.into(),
            work,
            status: CollectionStatus::Incomplete(stopped),
            native_coverage: None,
            capture: None,
            error_code: Some(error.code),
            diagnostic: error.diagnostic().cloned(),
            gap,
        },
        outcome,
        cost: Default::default(),
        pause_all: error.detail == Some(ErrorDetail::Outbox(OutboxProblem::Capacity)),
    })
}
fn retry_outcome(stopped: CollectionStop, code: Option<ErrorCode>, source_work: Option<SourceWorkState>) -> Outcome {
    match stopped {
        CollectionStop::SourceNotReady => Outcome::NotReady,
        CollectionStop::Pressure | CollectionStop::PressureUnavailable => Outcome::Pressure,
        CollectionStop::TimedOut | CollectionStop::Cancelled if source_work == Some(SourceWorkState::NotStarted) => {
            Outcome::NotStarted
        }
        CollectionStop::SourceUnavailable if settled_read_unavailable(code, source_work) => Outcome::ReadUnavailable,
        _ => Outcome::Failed,
    }
}
fn settled_read_unavailable(code: Option<ErrorCode>, source_work: Option<SourceWorkState>) -> bool {
    matches!(source_work, Some(SourceWorkState::NotStarted | SourceWorkState::Quiescent))
        && matches!(
            code,
            Some(ErrorCode::Unsupported | ErrorCode::PermissionDenied | ErrorCode::AuthFailed | ErrorCode::NotFound)
        )
}
pub(super) fn parse_time(value: &str) -> Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value).map(|at| at.with_timezone(&Utc)).map_err(|_| locate_error!(state_failed()))
}

#[cfg(test)]
mod tests {
    mod checkpoints;

    use culprit_model::{
        error_detail::CollectionStop,
        identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
        locate_error,
    };
    use culprit_protocol::{CollectionStatus, CollectionTarget, FleetWork, SourceWorkState};

    use super::*;

    #[test]
    fn only_settled_access_and_capability_failures_can_release_the_pool_early() {
        let fail = |code, state| {
            failure_for(
                WorkIdentity { target: "target", connection: "source", schedule: "recipe" },
                FleetWork::Capture,
                Error::new(code, String::new()),
                None,
                state,
            )
        };
        for code in [ErrorCode::Unsupported, ErrorCode::PermissionDenied, ErrorCode::AuthFailed, ErrorCode::NotFound] {
            for state in [SourceWorkState::NotStarted, SourceWorkState::Quiescent] {
                let retry = fail(code, Some(state)).unwrap();
                assert!(matches!(retry.outcome, Outcome::ReadUnavailable));
                assert_eq!(retry.event.status, CollectionStatus::Incomplete(CollectionStop::SourceUnavailable));
                assert_eq!(retry.event.error_code, Some(code));
            }
            assert!(matches!(fail(code, None).unwrap().outcome, Outcome::Failed));
            for state in [SourceWorkState::Active, SourceWorkState::Unconfirmed] {
                let error = fail(code, Some(state)).err().unwrap();
                assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
            }
            for stop in [CollectionStop::Pressure, CollectionStop::PressureUnavailable] {
                let outcome = retry_outcome(stop, Some(code), Some(SourceWorkState::Quiescent));
                assert!(matches!(outcome, Outcome::Pressure));
            }
        }
        let unknown = fail(ErrorCode::QueryFailed, Some(SourceWorkState::Quiescent)).unwrap();
        assert!(matches!(unknown.outcome, Outcome::Failed));
    }

    #[test]
    fn only_a_proven_pre_dispatch_stop_can_leave_resource_clocks_unchanged() {
        for stop in [CollectionStop::Cancelled, CollectionStop::TimedOut] {
            assert!(matches!(retry_outcome(stop, None, Some(SourceWorkState::NotStarted)), Outcome::NotStarted));
            for state in [Some(SourceWorkState::Quiescent), None] {
                assert!(matches!(retry_outcome(stop, None, state), Outcome::Failed));
            }
        }
        let before_start = Some(SourceWorkState::NotStarted);
        assert!(matches!(retry_outcome(CollectionStop::PressureUnavailable, None, before_start), Outcome::Pressure));
        assert!(matches!(retry_outcome(CollectionStop::SourceUnavailable, None, before_start), Outcome::Failed));
    }

    #[test]
    fn a_timeout_can_retry_only_after_an_explicit_capture_owner_proves_its_settlement() {
        for source_work in [
            None,
            Some(SourceWorkState::Active),
            Some(SourceWorkState::Unconfirmed),
            Some(SourceWorkState::NotStarted),
            Some(SourceWorkState::Quiescent),
        ] {
            let result = failure_for(
                WorkIdentity { target: "target", connection: "source", schedule: "recipe" },
                FleetWork::Capture,
                culprit_model::limits::timeout_error(),
                None,
                source_work,
            );
            if matches!(source_work, Some(SourceWorkState::NotStarted | SourceWorkState::Quiescent)) {
                let retry = result.unwrap();
                assert!(matches!(
                    (source_work, retry.outcome),
                    (Some(SourceWorkState::NotStarted), Outcome::NotStarted)
                        | (Some(SourceWorkState::Quiescent), Outcome::Failed)
                ));
                assert_ne!(retry.event.status, CollectionStatus::Complete);
                assert_eq!(retry.event.error_code, Some(ErrorCode::Timeout));
            } else {
                assert_eq!(CollectionStop::from_error(&result.err().unwrap()), CollectionStop::CancellationUnconfirmed);
            }
        }
    }

    #[test]
    fn fencing_keeps_the_native_shutdown_rule_without_emitting_a_capture_event() {
        let error = locate_error!(CollectionStop::CancellationUnconfirmed.error(), "capture.test.shutdown_unconfirmed");
        let failure = failure_for(
            WorkIdentity { target: "target", connection: "source", schedule: "recipe" },
            FleetWork::Capture,
            error,
            None,
            Some(SourceWorkState::Unconfirmed),
        )
        .err()
        .unwrap();
        assert_eq!(CollectionStop::from_error(&failure), CollectionStop::CancellationUnconfirmed);
        assert_eq!(failure.diagnostic().unwrap().locator(), Some("capture.test.shutdown_unconfirmed"));
        let health = crate::collector::health::tests::health();
        health.source_refused(&failure).unwrap();
        let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
        assert!(metrics.contains("culprit_collector_source_fenced 1\n"));
        assert!(metrics.contains("culprit_collector_failure_diagnostics_total{operation=\"collection\",locator=\"capture.test.shutdown_unconfirmed\",class=\"\"} 1\n"));
    }

    fn pool(namespace: &str) -> CollectionTarget {
        CollectionTarget::Shared(SharedResourceIdentity {
            engine: culprit_model::EngineId::from_static("mssql"),
            kind: SharedResourceKind::Pool,
            namespace: NativeIdentity::new(namespace),
            native: NativeIdentity::new("pool"),
        })
    }

    #[test]
    fn a_resource_change_or_invalid_identity_cannot_replace_the_pinned_subject() {
        let mut checkpoint = Checkpoint::default();
        let original = pool("instance-a");
        checkpoint.pin_target(&original).unwrap();
        assert!(checkpoint.pin_target(&pool("instance-b")).is_err());
        assert!(checkpoint.pin_target(&pool("")).is_err());
        assert_eq!(checkpoint.target.as_ref(), Some(&original));
    }

    #[test]
    fn native_database_identity_survives_a_rename_without_permitting_a_recreated_database() {
        let mut checkpoint = Checkpoint::default();
        let mut database = culprit_model::DatabaseIdentity::server(
            culprit_model::EngineId::from_static("fixture"),
            "app",
            "first.invalid",
            5432,
            None,
        );
        database.incarnation = Some("native-resource".into());
        checkpoint.pin_target(&database.clone().into()).unwrap();
        database.database = "renamed".into();
        checkpoint.pin_target(&database.clone().into()).unwrap();
        database.incarnation = Some("recreated".into());
        assert!(checkpoint.pin_target(&database.into()).is_err());
    }
}
