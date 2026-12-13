use super::{
    admission::AdmittedBackend,
    history,
    journal::FleetJournal,
    scheduler::{FocusedJob, HistoryLane, Job, Outcome, state_failed},
    storage::CaptureStorage,
    windows,
};
use crate::collector::capture::CaptureResult;
use chrono::{DateTime, Utc};
use culprit_core::telemetry::*;
use culprit_model::locate_error;
use culprit_model::{Error, ErrorCode, ErrorDetail, Result};
use culprit_model::{
    error_detail::{CollectionStop, OutboxProblem},
    plan::digest,
};
use culprit_protocol::{
    CollectionStatus, CollectionTarget, FleetCollectionEvent, FleetGap, FleetGapReason, FleetWork, SourceWorkState,
    TelemetryRange,
};
use culprit_read::cancellation::CollectionCancellation;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub(super) target: Option<CollectionTarget>,
    pub(super) last_until: Option<String>,
    pub(super) pending: Option<CollectionRequest>,
    pub(super) pending_gap: Option<TelemetryRange>,
    pub(super) history: Option<history::Scan>,
}
pub(super) struct WorkResult {
    pub event: FleetCollectionEvent,
    pub source: Option<CollectionDescription>,
    pub outcome: Outcome,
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
    cancellation: &CollectionCancellation,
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
    let (request, mut gap) = windows::request(&job.schedule, &job.subject, &checkpoint, now)?;
    checkpoint.pending = Some(request.clone());
    checkpoint.pending_gap = gap.clone();
    journal.save(&job.key, &checkpoint).await?;
    let capture = match backend.capture(&job.connection, request.clone(), storage.outbox, cancellation).await {
        Ok(capture) => capture,
        Err(error) => return capture_failure(job, error, gap, backend.source_work()),
    };
    let manifest = &capture.manifest;
    if let Some(source) = &manifest.description {
        checkpoint.pin_target(&source.target)?;
    }
    if manifest.request != request {
        return failure(
            job,
            FleetWork::Capture,
            culprit_model::locate_error!(CollectionStop::InvalidPage.error(), "fleet.capture.manifest_matches_request"),
            gap,
        );
    }
    if let Some(source) = &manifest.description
        && let Err(mismatch) = source.matches_request(&request)
    {
        return failure(job, FleetWork::Capture, mismatch, gap);
    }
    if manifest.status == CollectionStatus::Complete && manifest.description.is_none() {
        return failure(
            job,
            FleetWork::Capture,
            locate_error!(CollectionStop::InvalidPage.error(), "fleet.capture.completed_description_present"),
            gap,
        );
    }
    let retention_gap = manifest.status == CollectionStatus::Incomplete(CollectionStop::RetentionGap);
    if retention_gap
        && request.collection() == TelemetryCollection::ResourceHistory
        && manifest.description.as_ref().is_none_or(|description| {
            description
                .observation
                .sample_history()
                .is_none_or(|history| history.coverage_stop() != Some(CollectionStop::RetentionGap))
        })
    {
        return failure(job, FleetWork::Capture, locate_error!(CollectionStop::InvalidPage.error()), gap);
    }
    let completed_window = manifest.status == CollectionStatus::Complete
        && match &request.selection {
            CollectionSelection::ResourceHistory { .. } | CollectionSelection::DeadlockHistory { .. } => {
                manifest.description.as_ref().is_some_and(|source| source.observation.can_advance_history_window())
            }
            _ => true,
        };
    if completed_window || retention_gap {
        if let CollectionSelection::ResourceHistory { from, until }
        | CollectionSelection::DeadlockHistory { from, until } = &request.selection
        {
            checkpoint.last_until = Some(until.clone());
            if retention_gap {
                gap = Some(TelemetryRange::TimeWindow { from: from.clone(), until: until.clone() });
            }
        }
        checkpoint.pending = None;
        checkpoint.pending_gap = None;
    }
    let recorded_gap = gap
        .as_ref()
        .map(|range| {
            let reason = if retention_gap { FleetGapReason::NativeRetention } else { FleetGapReason::BackfillLimit };
            let range = range.canonical()?;
            let id =
                digest(&serde_json::to_vec(&(&job.key, &range, reason)).map_err(|_| locate_error!(state_failed()))?);
            Ok::<_, Error>(FleetGap {
                id,
                target: job.target.clone(),
                connection: job.connection.clone(),
                schedule: job.schedule.id.clone(),
                range,
                reason,
                recorded_at: now.to_rfc3339(),
                capture: Some(manifest.capture.clone()),
            })
        })
        .transpose()?;
    journal.save_progress(&job.key, &checkpoint, recorded_gap).await?;
    let complete_artifact = manifest.status == CollectionStatus::Complete;
    let mut result = completed(job, capture, gap, false)?;
    if complete_artifact && !completed_window {
        result.outcome = Outcome::Failed;
    }
    Ok(result)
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

pub(super) fn completed(
    job: &Job,
    capture: CaptureResult,
    gap: Option<TelemetryRange>,
    more: bool,
) -> Result<WorkResult> {
    completed_for(job.into(), capture, gap, more)
}
pub(super) fn completed_for(
    identity: WorkIdentity<'_>,
    capture: CaptureResult,
    gap: Option<TelemetryRange>,
    more: bool,
) -> Result<WorkResult> {
    let CaptureResult { manifest, diagnostic } = capture;
    if manifest.status == CollectionStatus::Incomplete(CollectionStop::CancellationUnconfirmed) {
        return Err(locate_error!(CollectionStop::CancellationUnconfirmed.error()));
    }
    let outcome = match manifest.status {
        CollectionStatus::Complete => {
            if more {
                Outcome::More
            } else {
                Outcome::Complete
            }
        }
        CollectionStatus::Incomplete(stopped) => retry_outcome(stopped),
    };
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
    let error_code = manifest.files.iter().find(|file| file.status == manifest.status).and_then(|file| file.error_code);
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
    let outcome = retry_outcome(stopped);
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
        pause_all: error.detail == Some(ErrorDetail::Outbox(OutboxProblem::Capacity)),
    })
}
fn retry_outcome(stopped: CollectionStop) -> Outcome {
    match stopped {
        CollectionStop::SourceNotReady => Outcome::More,
        CollectionStop::Pressure | CollectionStop::PressureUnavailable => Outcome::Pressure,
        _ => Outcome::Failed,
    }
}
pub(super) fn parse_time(value: &str) -> Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value).map(|at| at.with_timezone(&Utc)).map_err(|_| locate_error!(state_failed()))
}

#[cfg(test)]
mod tests {
    use culprit_model::{
        error_detail::CollectionStop,
        identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
        locate_error,
    };
    use culprit_protocol::{CollectionStatus, CollectionTarget, FleetWork, SourceWorkState};

    use super::*;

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
                assert!(matches!(retry.outcome, Outcome::Failed));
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
