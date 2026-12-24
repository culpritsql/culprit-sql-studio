//! Queue only after the counter capture has committed. Each batch owns a separate
//! admission. A fresh capture must still prove every version before publication.
use super::turn::Turn;
use super::{
    AdmittedBackend, Checkpoint, FleetJournal, FleetWork, Job, NextBatch, Outcome, WorkResult, metadata_failure,
    metadata_result, state_failed,
};
use chrono::{DateTime, Utc};
use culprit_model::{Result, TelemetryInterval, locate_error};
use culprit_protocol::{
    CollectionStop, NativeReadContext,
    query_definitions::hydration::{BodyRead, BodyRequest, BodyVersion, MissingBody},
};
use serde::{Deserialize, Serialize};
use std::num::NonZeroUsize;

/// More than this many slow definitions in one pass say that the server is slow, not they.
const MAX_SET_ASIDE: usize = 16;

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum BatchPolicy {
    Normal,
    /// Smaller reads for what one read asked for that timed out. It ended before `until`.
    Reduced {
        limit: NonZeroUsize,
        until: usize,
    },
    Yield,
}

/// What an interval reads next: a pass over its missing definitions, and how many at their end were too slow before.
pub(super) struct Queue {
    pub turn: Turn,
    pub alone: usize,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Pending {
    owner: NativeReadContext,
    route: String,
    next: usize,
    count: usize,
    turn: Turn,
    batches: BatchPolicy,
    /// The last ones of the queue. Each is read alone, so that a slow one holds back no other.
    alone: usize,
    /// Left out of this pass because they timed out.
    slow: Vec<BodyVersion>,
}

impl Pending {
    pub fn new(owner: &NativeReadContext, route: &str, count: usize, queue: Queue) -> Result<Self> {
        if !owner.has_qualified_local_owner() || !culprit_model::valid_digest(route) || count == 0 {
            return Err(locate_error!(state_failed()));
        }
        let Queue { turn, alone } = queue;
        let batches = BatchPolicy::Normal;
        Ok(Self { owner: owner.clone(), route: route.to_owned(), next: 0, count, turn, batches, alone, slow: vec![] })
    }

    pub fn ready(&self, now: DateTime<Utc>) -> bool {
        self.next < self.turn.boundary(self.count)
            && self.turn.within_deadline(now)
            && !matches!(self.batches, BatchPolicy::Yield)
    }

    pub fn next_batch(&self) -> NextBatch {
        self.turn.next_batch()
    }

    /// The most definitions that the next read may ask for.
    fn batch_limit(&self) -> usize {
        let together = self.count - self.alone;
        let limit = if self.next < together { self.turn.boundary(together) - self.next } else { 1 };
        match self.batches {
            BatchPolicy::Reduced { limit: reduced, .. } => limit.min(reduced.get()),
            _ => limit,
        }
    }

    // A verified header decides what is still missing after a failed read.
    // Slow bodies follow the others once, and the last pass leaves them out.
    // The capture keeps their gap and reconciliation can retry them on the next turn.
    pub fn requeue(&self, now: DateTime<Utc>, missing: &mut Vec<MissingBody>) -> Option<Queue> {
        let boundary = self.turn.boundary(self.count);
        if !self.turn.within_deadline(now) || self.next != boundary {
            return None;
        }
        // A plan can recompile after its body read. Only the new capture
        // knows which versions still need to be fetched.
        let turn = self.turn.following(boundary < self.count || !self.slow.is_empty())?;
        let is_slow = |entry: &MissingBody| self.slow.iter().any(|slow| entry.version.is_revision_of(slow));
        if turn.is_last() {
            missing.retain(|entry| !is_slow(entry));
        }
        missing.sort_by_key(is_slow);
        let alone = missing.iter().filter(|entry| is_slow(entry)).count();
        (!missing.is_empty()).then_some(Queue { turn, alone })
    }

    // A confirmed timeout gets one smaller request. If that is too slow as well,
    // its bodies are set aside and the others go on. Returns what was set aside.
    fn limited(&mut self, request: &BodyRequest) -> Result<Vec<BodyRead>> {
        let first = request.statements().next().ok_or_else(|| locate_error!(state_failed()))?;
        let count = request.versions.len();
        if count > 1 && self.batches == BatchPolicy::Normal {
            let limit = NonZeroUsize::new((first.len() / 2).min(MAX_SET_ASIDE)).unwrap_or(NonZeroUsize::MIN);
            self.batches = BatchPolicy::Reduced { limit, until: self.next + count };
            return Ok(Vec::new());
        }
        if self.slow.len() + count > MAX_SET_ASIDE {
            self.batches = BatchPolicy::Yield;
            return Ok(Vec::new());
        }
        self.batches = BatchPolicy::Normal;
        self.advance(count);
        self.slow.extend(request.versions.iter().cloned());
        let unread = |requested: &BodyVersion| BodyRead { requested: requested.clone(), observed: None };
        Ok(request.versions.iter().map(unread).collect())
    }

    fn advance(&mut self, count: usize) {
        self.next += count;
        if matches!(self.batches, BatchPolicy::Reduced { until, .. } if self.next >= until) {
            self.batches = BatchPolicy::Normal;
        }
    }

    pub fn complete(&self) -> bool {
        self.next == self.count
    }

    pub fn validate(&self, target: &culprit_protocol::CollectionTarget) -> Result<()> {
        let boundary = self.turn.boundary(self.count);
        if self.next > boundary
            || boundary > self.count
            || self.count == 0
            || matches!(self.batches, BatchPolicy::Reduced { limit, until }
                if limit.get() > self.count / 2 || until <= self.next || until > boundary)
            || self.alone > self.count
            || self.slow.len() > MAX_SET_ASIDE.min(self.next)
            || !self.slow.iter().all(BodyVersion::is_valid)
            || !self.owner.has_qualified_local_owner()
            || !self.owner.target.same_resource(target)
            || !culprit_model::valid_digest(&self.route)
        {
            return Err(locate_error!(state_failed()));
        }
        Ok(())
    }
}

pub(super) async fn step(
    backend: &AdmittedBackend<'_>,
    journal: &FleetJournal,
    job: &Job,
    checkpoint: &mut Checkpoint,
    interval: TelemetryInterval,
    scope_id: &str,
    now: DateTime<Utc>,
) -> Result<WorkResult> {
    let pending = checkpoint
        .history
        .as_mut()
        .and_then(|scan| match &mut scan.stage {
            super::Stage::Definitions(pending) => Some(pending),
            _ => None,
        })
        .ok_or_else(|| locate_error!(state_failed()))?;
    let offset = pending.next;
    let route = pending.route.clone();
    let budget = job.schedule.budget.clone();
    let mut versions = journal.pending_definitions(&job.key, offset, &budget).await?;
    if versions.len() > pending.count - offset {
        return Err(locate_error!(state_failed()));
    }
    versions.truncate(pending.batch_limit());
    let request = BodyRequest { owner: pending.owner.clone(), interval, versions, budget };
    request.validate()?;
    let batch = match backend.definitions(&job.connection, &request, &route).await {
        Ok(results) => results,
        Err(error) => {
            // Validate settlement before mutating durable progress.
            let failure = metadata_failure(job, FleetWork::ReadDefinitions, error)?;
            if matches!(failure.outcome, Outcome::NotStarted) {
                return Ok(failure);
            }
            match failure.event.status {
                culprit_protocol::CollectionStatus::Incomplete(CollectionStop::SourceChanged) => {
                    // The archive has its counters already, and that must not end it without its definitions.
                    checkpoint.failing.interrupted(&request.interval, scope_id, now);
                    checkpoint.history = None;
                    journal.queue_definitions(&job.key, checkpoint, Vec::new()).await?;
                }
                culprit_protocol::CollectionStatus::Incomplete(
                    CollectionStop::TimedOut | CollectionStop::ByteLimit,
                ) => {
                    let set_aside = pending.limited(&request)?;
                    if set_aside.is_empty() {
                        journal.save(&job.key, checkpoint).await?;
                    } else {
                        journal.settle_definitions(&job.key, &route, offset, checkpoint, set_aside).await?;
                    }
                }
                _ => {}
            }
            return Ok(failure);
        }
    };
    let results = batch.reads;
    request.validate_results(&results)?;
    pending.advance(results.len());
    let next = pending.next_batch();
    journal.settle_definitions(&job.key, &route, offset, checkpoint, results).await?;
    let mut progress = metadata_result(job, FleetWork::ReadDefinitions, true);
    progress.outcome = Outcome::ContinueBatch(next);
    progress.cost = batch.cost;
    Ok(progress)
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{
        DatabaseIdentity,
        identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
        plan::digest,
    };
    use culprit_protocol::{CollectionBudget, SourcePartition, query_definitions::hydration::BodyKind};

    use chrono::TimeDelta;

    fn first(now: DateTime<Utc>) -> Turn {
        let interval = TelemetryInterval {
            native_id: "15".into(),
            from: (now - TimeDelta::hours(2)).to_rfc3339(),
            until: (now - TimeDelta::hours(1)).to_rfc3339(),
        };
        Turn::first(&interval, now, &[]).unwrap()
    }

    fn whole(turn: Turn) -> Queue {
        Queue { turn, alone: 0 }
    }

    fn context(writable: bool) -> NativeReadContext {
        NativeReadContext {
            target: DatabaseIdentity::server(
                culprit_portable_roster::engine_ids::MSSQL,
                "db",
                "original.invalid",
                1433,
                None,
            )
            .into(),
            partition: SourcePartition::InstanceLocal {
                member: Some(SharedResourceIdentity {
                    engine: culprit_portable_roster::engine_ids::MSSQL,
                    kind: SharedResourceKind::Instance,
                    namespace: NativeIdentity::new("machine"),
                    native: NativeIdentity::new("original-instance"),
                }),
                epoch: Some("original-process-and-db".into()),
            },
            observed_from: "2020-01-01T00:00:00Z".into(),
            observed_until: "2020-01-01T00:00:01Z".into(),
            database_writable: Some(writable),
        }
    }

    #[test]
    fn a_short_historical_interval_can_finish_both_text_and_plan_reads_across_a_restart() {
        let now = super::super::parse_time("2026-12-01T10:00:00Z").unwrap();
        let interval = TelemetryInterval {
            native_id: "1".into(),
            from: (now - TimeDelta::minutes(3)).to_rfc3339(),
            until: (now - TimeDelta::minutes(2)).to_rfc3339(),
        };
        let turn = Turn::first(&interval, now, &[]).unwrap();
        let mut pending = Pending::new(&context(true), &digest(b"route"), 2, whole(turn)).unwrap();
        assert!(pending.ready(now + TimeDelta::seconds(31)));
        pending.next = 1;
        let checkpoint = serde_json::to_vec(&pending).unwrap();
        let pending: Pending = serde_json::from_slice(&checkpoint).unwrap();
        assert!(pending.ready(now + TimeDelta::seconds(62)));
        assert!(!pending.ready(now + TimeDelta::minutes(12)));
    }

    fn plan_request(now: DateTime<Utc>, id: &str) -> BodyRequest {
        BodyRequest {
            owner: context(true),
            interval: TelemetryInterval {
                native_id: "15".into(),
                from: (now - TimeDelta::hours(2)).to_rfc3339(),
                until: (now - TimeDelta::hours(1)).to_rfc3339(),
            },
            versions: vec![BodyVersion {
                kind: BodyKind::Plan,
                native_id: id.into(),
                identity: digest(id.as_bytes()),
                digest: digest(b"content"),
                source_bytes: 1024 * 1024,
            }],
            budget: CollectionBudget::upper_limits(),
        }
    }

    /// As a restart would find it.
    fn reopened(pending: &Pending) -> Pending {
        let saved: Pending = serde_json::from_slice(&serde_json::to_vec(pending).unwrap()).unwrap();
        saved.validate(&context(true).target).unwrap();
        saved
    }

    fn plans(now: DateTime<Utc>, ids: &[&str]) -> BodyRequest {
        let versions = ids.iter().flat_map(|id| plan_request(now, id).versions).collect();
        BodyRequest { versions, ..plan_request(now, "1") }
    }

    fn missing(request: &BodyRequest) -> Vec<MissingBody> {
        request.versions.iter().map(|version| MissingBody { version: version.clone(), priority: false }).collect()
    }

    #[test]
    fn a_batch_that_timed_out_twice_is_set_aside_and_the_others_go_on() {
        let now = super::super::parse_time("2026-12-01T10:00:00Z").unwrap();
        let mut pending = Pending::new(&context(true), &digest(b"route"), 10, whole(first(now))).unwrap();
        assert_eq!(pending.batch_limit(), 10);
        assert!(pending.limited(&plans(now, &["1", "2", "3"])).unwrap().is_empty());
        let mut pending = reopened(&pending);
        assert_eq!((pending.next, pending.batch_limit()), (0, 1), "each large plan has a statement of its own");
        assert!(pending.ready(now) && !pending.ready(now + TimeDelta::minutes(12)));
        let set_aside = pending.limited(&plans(now, &["1"])).unwrap();
        assert!(matches!(set_aside.as_slice(), [read] if read.observed.is_none() && read.requested.native_id == "1"));
        let pending = reopened(&pending);
        assert_eq!((pending.next, pending.batch_limit()), (1, 9));

        // Only the read that timed out is repeated in small parts.
        let mut pending = reopened(&pending);
        assert!(pending.limited(&plans(now, &["2", "3", "4"])).unwrap().is_empty());
        for next in 2..=4 {
            assert_eq!(pending.batch_limit(), 1);
            pending.advance(1);
            assert_eq!(pending.next, next);
        }
        let pending = reopened(&pending);
        assert_eq!(pending.batch_limit(), 6);
        assert!(pending.ready(now) && !pending.complete());
    }

    #[test]
    fn a_server_that_is_too_slow_for_everything_ends_the_turn() {
        let now = super::super::parse_time("2026-12-01T10:00:00Z").unwrap();
        let mut pending = Pending::new(&context(true), &digest(b"route"), 40, whole(first(now))).unwrap();
        for id in 0..MAX_SET_ASIDE {
            assert!(pending.ready(now));
            assert_eq!(pending.limited(&plan_request(now, &id.to_string())).unwrap().len(), 1);
        }
        assert!(pending.limited(&plan_request(now, "last")).unwrap().is_empty());
        let pending = reopened(&pending);
        assert_eq!(pending.next, MAX_SET_ASIDE);
        assert!(!pending.ready(now));
        assert!(pending.requeue(now, &mut missing(&plans(now, &["last"]))).is_none());
    }

    #[test]
    fn a_slow_top_plan_follows_alone_after_the_rest_and_the_last_pass_leaves_it_out() {
        let now = super::super::parse_time("2026-12-01T10:00:00Z").unwrap();
        let mut queue = missing(&plans(now, &["7", "8", "9"]));
        queue[0].priority = true;
        queue[1].priority = true;
        let turn = Turn::first(&plan_request(now, "7").interval, now, &queue).unwrap();
        let mut top = Pending::new(&context(true), &digest(b"route"), 3, whole(turn)).unwrap();
        assert_eq!((top.batch_limit(), top.next_batch()), (2, NextBatch::TopQueries));
        assert_eq!(top.limited(&plan_request(now, "7")).unwrap().len(), 1);
        assert_eq!((top.batch_limit(), top.next_batch()), (1, NextBatch::TopQueries));
        assert!(top.requeue(now, &mut queue.clone()).is_none(), "the other top query is still unread");
        top.advance(1);
        assert!(!top.ready(now), "the top queries are published before anything else is read");

        // The slow plan has a new revision by the time of the next capture.
        queue.remove(1);
        queue[0].version.digest = digest(b"another revision");
        let rest = reopened(&top).requeue(now, &mut queue).unwrap();
        assert_eq!(queue.iter().map(|entry| entry.version.native_id.as_str()).collect::<Vec<_>>(), ["9", "7"]);
        assert_eq!((rest.alone, rest.turn.next_batch()), (1, NextBatch::Rest));
        let mut rest = Pending::new(&context(true), &digest(b"route"), 2, rest).unwrap();
        for id in ["9", "7"] {
            assert_eq!(rest.batch_limit(), 1);
            assert_eq!(rest.limited(&plan_request(now, id)).unwrap().len(), 1);
        }
        assert!(reopened(&rest).complete());
        assert!(rest.requeue(now, &mut queue).is_none(), "both are left for the next visit of this interval");
        queue.extend(missing(&plan_request(now, "10")));
        assert!(rest.requeue(now, &mut queue).unwrap().turn.is_last());
        assert_eq!(queue.len(), 1);
    }

    #[test]
    fn a_recompile_after_the_body_read_gets_one_refresh_without_renewing_the_turn() {
        let now = super::super::parse_time("2026-12-01T10:00:00Z").unwrap();
        let mut pending = Pending::new(&context(true), &digest(b"route"), 1, whole(first(now))).unwrap();
        pending.next = 1;
        assert!(pending.requeue(now, &mut Vec::new()).is_none());
        let mut missing = missing(&plan_request(now, "7"));
        let refresh = pending.requeue(now + TimeDelta::minutes(1), &mut missing).unwrap();
        let mut retry = Pending::new(&context(true), &digest(b"route"), 1, refresh).unwrap();
        assert!(!retry.ready(now + TimeDelta::minutes(12)));
        retry.next = 1;
        assert!(retry.requeue(now, &mut missing).is_none());
    }
}
