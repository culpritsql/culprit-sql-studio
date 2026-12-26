//! The selected interval owns receipt checks, manifest identity and committing a verified revision.
use super::{
    AdmittedBackend, Checkpoint, FleetJournal, Job, NextBatch, Outcome, Policy, Stage, WorkResult, advance,
    definitions::{Pending, Queue},
    give_up, metadata_result, parse_time,
    reconciliations::{Again, RETRY_DELAY},
    state_failed,
    turn::Turn,
    work,
};
use crate::collector::fleet::storage::CaptureStorage;
use chrono::{DateTime, TimeDelta, Utc};
use culprit_core::telemetry::{CollectionManifest, CollectionRequest, CollectionSelection, NativeRange};
use culprit_model::{ErrorCode, Result, TelemetryInterval, locate_error};
use culprit_protocol::{
    CapturedRange, CollectionStatus, CollectionStop, CollectionSubject, FleetWork, SourcePartition, SourceWorkState,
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
    pub fn new<'a>(
        page: &IntervalDiscoveryPage,
        interval: &'a TelemetryInterval,
        older: impl Iterator<Item = &'a TelemetryInterval>,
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

    /// An interval that keeps failing makes way for the others.
    pub async fn collect(
        &self,
        backend: &AdmittedBackend<'_>,
        journal: &FleetJournal,
        storage: &mut CaptureStorage<'_, NativeRange>,
        job: &Job,
        cancellation: &CancellationToken,
        checkpoint: &mut Checkpoint,
    ) -> Result<WorkResult> {
        let mut result = self.read(backend, journal, storage, job, cancellation, checkpoint).await?;
        if !was_tried_in_vain(&result) {
            return Ok(result);
        }
        if checkpoint.failing.failed(&self.interval, &self.range.scope_id, self.now) {
            advance(checkpoint, job.lane, self.now)?;
            // Its definitions aren't read either.
            journal.queue_definitions(&job.key, checkpoint, Vec::new()).await?;
            let lost = give_up(journal, storage, job, checkpoint, None, self.now).await?;
            result.event.gap = result.event.gap.or(lost);
        } else {
            journal.save(&job.key, checkpoint).await?;
        }
        Ok(result)
    }

    async fn read(
        &self,
        backend: &AdmittedBackend<'_>,
        journal: &FleetJournal,
        storage: &mut CaptureStorage<'_, NativeRange>,
        job: &Job,
        cancellation: &CancellationToken,
        checkpoint: &mut Checkpoint,
    ) -> Result<WorkResult> {
        let scan = checkpoint.history.as_mut().ok_or_else(|| locate_error!(state_failed()))?;
        if let Stage::Definitions(pending) = &scan.stage
            && let Some((captured, again)) = pending.without_news()?
        {
            checkpoint.recent.record(&self.range, &self.interval, captured, self.cutoff, again)?;
            let more = advance(checkpoint, job.lane, self.now)?;
            journal.queue_definitions(&job.key, checkpoint, Vec::new()).await?;
            return Ok(metadata_result(job, FleetWork::SkipCommitted, more));
        }
        // One that was set aside may have its counters in the archive already. What failed is its last capture.
        if matches!(scan.stage, Stage::Ready)
            && !checkpoint.failing.is_set_aside(&self.interval)
            && (parse_time(&self.interval.until)? < self.cutoff
                || checkpoint.recent.is_settled(&self.range, self.discovered_at, &checkpoint.slow)?)
        {
            match storage.captured(&self.range).await {
                // The archive didn't answer, and the database wasn't asked. So its pool has nothing to rest for.
                Err(error) => {
                    let failure = work::failure(job, FleetWork::SkipCommitted, error, SourceWorkState::NotStarted)?;
                    return Ok(WorkResult { outcome: Outcome::NotStarted, ..failure });
                }
                Ok(true) => {
                    let more = advance(checkpoint, job.lane, self.now)?;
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
        let reasons = checkpoint.slow.reasons();
        let (capture, missing) =
            match backend.capture_history(job, request.clone(), storage.outbox, cancellation, journal, reasons).await {
                Ok(capture) => capture,
                Err(error) => return work::capture_failure(job, error, None, backend),
            };
        let manifest = &capture.manifest;
        if let Some(description) = &manifest.description {
            match checkpoint.pin_target(&description.target) {
                Ok(None) => {}
                Ok(Some(other)) => {
                    let (capture, source_work) = (capture.manifest.capture, backend.source_work());
                    return work::changed(job, FleetWork::Capture, other, Some(capture), source_work);
                }
                Err(error) => return work::capture_failure(job, error, None, backend),
            }
        }
        if let Err(error) = self.verify(manifest, &request) {
            return work::capture_failure(job, error, None, backend);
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
        checkpoint.failing.was_read(&self.interval);
        let history = manifest
            .description
            .as_ref()
            .and_then(|description| description.query_history())
            .ok_or_else(|| locate_error!(state_failed()))?;
        // What rests is missing in this capture, and comes back later.
        let waits_for_server = !missing.is_empty() && checkpoint.slow.server_rests(self.now);
        if waits_for_server {
            missing.clear();
        }
        let rest = checkpoint.slow.leave_out(&mut missing, self.now);
        let alone = checkpoint.slow.put_last(&mut missing);
        let older = self.older.iter().map(|range| checkpoint.recent.knows(range)).collect::<Result<Vec<_>>>()?;
        let scan = checkpoint.history.as_mut().ok_or_else(|| locate_error!(state_failed()))?;
        let previous = match &scan.stage {
            Stage::Definitions(pending) => Some(pending.as_ref()),
            _ => None,
        };
        let turn = match previous {
            _ if missing.is_empty() => None,
            Some(pending) => pending.following(self.now),
            None => Some(Turn::first(&self.interval, self.now, &missing)?),
        };
        let rests_until = rest.map(|rest| self.now + rest);
        let queue = turn.filter(|turn| turn.within_deadline(self.now)).map(|turn| Queue { turn, alone, rests_until });
        let again = match rest {
            _ if waits_for_server => Again::WhenTheServerAnswers,
            _ if !missing.is_empty() => Again::In(RETRY_DELAY),
            Some(rest) => Again::In(rest),
            None => Again::Never,
        };
        let unfinished = previous.is_some_and(|pending| !pending.complete());
        let next = queue.as_ref().map(|queue| queue.turn.next_batch());
        let owner = history.acquisition_owner.as_deref().filter(|_| history.uses_versioned_definitions());
        if let Some(owner) = owner
            && next != Some(NextBatch::TopQueries)
        {
            // Discovery can precede this verified counter read by many batches.
            // Use the source clock at the start of the actual acquisition.
            let acquired_at = parse_time(&owner.observed_from)?;
            checkpoint.recent.record(&self.range, &self.interval, acquired_at, self.cutoff, again)?;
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
        let more = advance(checkpoint, job.lane, self.now)?;
        if unfinished {
            journal.queue_definitions(&job.key, checkpoint, Vec::new()).await?;
        } else {
            journal.save(&job.key, checkpoint).await?;
        }
        Ok(if more { Outcome::More } else { Outcome::Complete })
    }
}

/// A read that never began says nothing about its interval, and neither does one that ended because the server was busy or
/// the collector stopped. The same goes for a refused login, a missing right and a server that can't be reached: they
/// concern every interval, and all of them are read once that is over.
fn was_tried_in_vain(result: &WorkResult) -> bool {
    let event = &result.event;
    let never_connected = event.capture.is_none() && event.error_code == Some(ErrorCode::ConnectionFailed);
    event.work == FleetWork::Capture
        && result.changed.is_none()
        && event.status != CollectionStatus::Incomplete(CollectionStop::Cancelled)
        && matches!(
            result.outcome,
            Outcome::Failed
                | Outcome::ReadStopped
                | Outcome::Unanswered
                | Outcome::NoConnection
                | Outcome::OutOfTime
                | Outcome::DatabaseUnavailable
                | Outcome::ReadFailed
                | Outcome::NotReady
        )
        && !never_connected
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{CaptureIdentity, Error};
    use culprit_protocol::SourceWorkState::{NotStarted, Quiescent};

    #[test]
    fn only_a_read_that_began_and_failed_by_itself_was_tried_in_vain() {
        let inventory = crate::collector::fleet::test_support::inventory(
            culprit_core::telemetry::ScheduledCollection::QueryHistory {
                lookback_seconds: 7_200,
                reconcile_seconds: 7_200,
            },
        );
        let job = crate::collector::fleet::test_support::job(&inventory);
        let failed = |error: Error, source_work| work::failure(&job, FleetWork::Capture, error, source_work);
        let tried = |error: Error, source_work| was_tried_in_vain(&failed(error, source_work).unwrap());
        for stop in [
            CollectionStop::TimedOut,
            CollectionStop::ByteLimit,
            CollectionStop::InvalidPage,
            CollectionStop::SourceUnavailable,
            CollectionStop::SourceNotReady,
        ] {
            assert!(tried(stop.error(), Quiescent), "{stop:?}");
        }
        for code in [ErrorCode::PermissionDenied, ErrorCode::AuthFailed, ErrorCode::ConnectionFailed] {
            assert!(!tried(Error::new(code, "every other hour fails like this too"), Quiescent), "{code:?}");
        }
        // The server closed the connection in the middle of this read, and that may be because of the read.
        let mut lost = failed(Error::new(ErrorCode::ConnectionFailed, "gone"), Quiescent);
        let capture = CaptureIdentity { observation_id: "observation".into(), revision: None };
        lost.as_mut().unwrap().event.capture = Some(capture);
        assert!(was_tried_in_vain(&lost.unwrap()));
        for (stop, source_work) in [
            (CollectionStop::Pressure, Quiescent),
            (CollectionStop::Cancelled, Quiescent),
            (CollectionStop::Cancelled, NotStarted),
            (CollectionStop::TimedOut, NotStarted),
            (CollectionStop::AdmissionExpired, NotStarted),
            (CollectionStop::AdmissionExpired, Quiescent),
        ] {
            assert!(!tried(stop.error(), source_work), "{stop:?} {source_work:?}");
        }
        let archive =
            work::failure(&job, FleetWork::SkipCommitted, CollectionStop::TimedOut.error(), NotStarted).unwrap();
        assert!(!was_tried_in_vain(&archive), "the archive didn't say whether it has the interval");
    }
}
