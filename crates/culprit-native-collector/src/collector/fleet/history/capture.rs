//! The selected interval owns receipt checks, manifest identity and committing a verified revision.
use super::{
    AdmittedBackend, Checkpoint, FleetJournal, Job, NextBatch, Outcome, Policy, Stage, WorkResult, advance,
    definitions::{Pending, Queue},
    metadata_result, parse_time, state_failed, work,
};
use crate::collector::fleet::storage::CaptureStorage;
use chrono::{DateTime, TimeDelta, Utc};
use culprit_core::telemetry::{CollectionManifest, CollectionRequest, CollectionSelection, NativeRange};
use culprit_model::{Result, TelemetryInterval, locate_error};
use culprit_protocol::{
    CapturedRange, CollectionStatus, CollectionStop, CollectionSubject, FleetWork, SourcePartition,
    collector_fleet::IntervalDiscoveryPage, query_definitions::hydration::MissingBody,
};
use tokio_util::sync::CancellationToken;

pub(super) struct Interval {
    interval: TelemetryInterval,
    source: String,
    partition: SourcePartition,
    range: CapturedRange,
    /// What this scan reads after this interval.
    older: Vec<CapturedRange>,
    discovered_at: DateTime<Utc>,
    cutoff: DateTime<Utc>,
    now: DateTime<Utc>,
}

impl Interval {
    pub fn new(
        page: &IntervalDiscoveryPage,
        interval: &TelemetryInterval,
        older: &[TelemetryInterval],
        policy: &Policy,
    ) -> Result<Self> {
        let observed = parse_time(&page.observed_at)?;
        let cutoff = observed - TimeDelta::seconds(i64::from(policy.reconcile_seconds));
        let range = |interval| page.partition.captured_interval(&page.database, &page.source, interval);
        Ok(Self {
            interval: interval.clone(),
            source: page.source.clone(),
            partition: page.partition.clone(),
            range: range(interval)?,
            older: older
                .iter()
                .filter(|interval| parse_time(&interval.until).is_ok_and(|end| end >= cutoff))
                .map(range)
                .collect::<Result<_>>()?,
            discovered_at: observed,
            cutoff,
            now: policy.now,
        })
    }

    fn request(&self, job: &Job) -> CollectionRequest {
        CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::QueryHistory {
                from: self.interval.from.clone(),
                until: self.interval.until.clone(),
            },
            budget: job.schedule.budget.clone(),
        }
    }

    fn verify(&self, manifest: &CollectionManifest, request: &CollectionRequest) -> Result<()> {
        if manifest.request != *request
            || manifest.status == CollectionStatus::Complete && manifest.description.is_none()
        {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        let Some(description) = &manifest.description else { return Ok(()) };
        if description.source != self.source
            || description.partition != self.partition
            || description.query_history().is_none_or(|history| history.interval.native_id != self.interval.native_id)
        {
            return Err(locate_error!(CollectionStop::SourceChanged.error()));
        }
        description
            .matches_request(request)
            .map_err(|mismatch| CollectionStop::SourceChanged.error().with_diagnostic_from(&mismatch))
    }

    pub async fn collect(
        &self,
        backend: &AdmittedBackend<'_>,
        journal: &FleetJournal,
        storage: &mut CaptureStorage<'_, NativeRange>,
        job: &Job,
        cancellation: &CancellationToken,
        checkpoint: &mut Checkpoint,
    ) -> Result<WorkResult> {
        let scan = checkpoint.history.as_mut().ok_or_else(|| locate_error!(state_failed()))?;
        if matches!(scan.stage, Stage::Ready)
            && (parse_time(&self.interval.until)? < self.cutoff
                || checkpoint.recent.is_settled(&self.range, self.discovered_at)?)
        {
            match storage.captured(&self.range).await {
                Err(error) => return work::failure(job, FleetWork::SkipCommitted, error, None),
                Ok(true) => {
                    let more = advance(checkpoint)?;
                    journal.save(&job.key, checkpoint).await?;
                    return Ok(metadata_result(job, FleetWork::SkipCommitted, more));
                }
                Ok(false) => {
                    scan.stage = Stage::Capturing;
                    journal.save(&job.key, checkpoint).await?;
                }
            }
        }
        let request = self.request(job);
        let (capture, missing) =
            match backend.capture_history(job, request.clone(), storage.outbox, cancellation, journal).await {
                Ok(capture) => capture,
                Err(error) => return work::capture_failure(job, error, None, backend.source_work()),
            };
        let manifest = &capture.manifest;
        if let Some(description) = &manifest.description {
            match checkpoint.pin_target(&description.target) {
                Ok(None) => {}
                Ok(Some(other)) => {
                    let (capture, source_work) = (capture.manifest.capture, backend.source_work());
                    return work::changed(job, FleetWork::Capture, other, Some(capture), Some(source_work));
                }
                Err(error) => return work::failure(job, FleetWork::Capture, error, None),
            }
        }
        if let Err(error) = self.verify(manifest, &request) {
            return work::failure(job, FleetWork::Capture, error, None);
        }
        let outcome = if manifest.status == CollectionStatus::Complete {
            self.commit(journal, job, checkpoint, manifest, missing, backend.used_route_revision()).await?
        } else {
            journal.save(&job.key, checkpoint).await?;
            Outcome::More
        };
        work::completed_for(job.into(), capture, backend.source_work(), None, outcome)
    }

    async fn commit(
        &self,
        journal: &FleetJournal,
        job: &Job,
        checkpoint: &mut Checkpoint,
        manifest: &CollectionManifest,
        mut missing: Vec<MissingBody>,
        route: Option<&str>,
    ) -> Result<Outcome> {
        let history = manifest
            .description
            .as_ref()
            .and_then(|description| description.query_history())
            .ok_or_else(|| locate_error!(state_failed()))?;
        let older = self.older.iter().map(|range| checkpoint.recent.knows(range)).collect::<Result<Vec<_>>>()?;
        let scan = checkpoint.history.as_mut().ok_or_else(|| locate_error!(state_failed()))?;
        let previous = match &scan.stage {
            Stage::Definitions(pending) => Some(pending.as_ref()),
            _ => None,
        };
        let all_resolved = missing.is_empty();
        let queue = match previous {
            _ if all_resolved => None,
            Some(pending) => pending.requeue(self.now, &mut missing),
            None => {
                let turn = super::turn::Turn::first(&self.interval, self.now, &missing)?;
                Some(Queue { turn, alone: 0 })
            }
        };
        let queue = queue.filter(|queue| queue.turn.within_deadline(self.now));
        let unfinished = previous.is_some_and(|pending| !pending.complete());
        let next = queue.as_ref().map(|queue| queue.turn.next_batch());
        let owner = history.acquisition_owner.as_deref().filter(|_| history.uses_versioned_definitions());
        if let Some(owner) = owner
            && next != Some(NextBatch::TopQueries)
        {
            // Discovery can precede this verified counter read by many batches.
            // Use the source clock at the start of the actual acquisition.
            let acquired_at = parse_time(&owner.observed_from)?;
            checkpoint.recent.record(&self.range, &self.interval, acquired_at, self.cutoff, all_resolved)?;
        }
        // The counters and top queries of every interval in reach come before the rest of any. Otherwise a long rest
        // would keep an older interval waiting until nobody looks for it any more.
        let makes_way = next == Some(NextBatch::Rest) && older.contains(&false);
        if let Some(queue) = queue
            && !makes_way
        {
            let next = queue.turn.next_batch();
            let owner = owner.ok_or_else(|| locate_error!(state_failed()))?;
            let route = route.ok_or_else(|| locate_error!(state_failed()))?;
            let pending = Pending::new(owner, route, missing.len(), queue)?;
            scan.stage = Stage::Definitions(Box::new(pending));
            journal.queue_definitions(&job.key, checkpoint, missing).await?;
            return Ok(Outcome::ContinueBatch(next));
        }
        let more = advance(checkpoint)?;
        if unfinished {
            journal.queue_definitions(&job.key, checkpoint, Vec::new()).await?;
        } else {
            journal.save(&job.key, checkpoint).await?;
        }
        Ok(if more { Outcome::More } else { Outcome::Complete })
    }
}
