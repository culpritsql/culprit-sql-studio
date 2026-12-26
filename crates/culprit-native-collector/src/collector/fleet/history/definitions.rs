//! Queue only after the counter capture has committed. Each batch owns a separate
//! admission. A fresh capture must still prove every version before publication.
use super::{
    AdmittedBackend, Checkpoint, FleetJournal, FleetWork, Job, NextBatch, Outcome, WorkResult, metadata_failure,
    metadata_result, parse_time, reconciliations::Again, slow::Tried, state_failed, turn::Turn,
};
use chrono::{DateTime, Utc};
use culprit_model::{Result, TelemetryInterval, locate_error, plan::PayloadUnavailable};
use culprit_protocol::{
    CollectionStop, NativeReadContext,
    query_definitions::hydration::{BodyRead, BodyRequest, BodyVersion, MissingBody},
};
use serde::{Deserialize, Serialize};
use std::num::NonZeroUsize;

/// When more of them in a row don't arrive, although each is asked for alone, the server is slow and not they.
const MAX_SLOW_IN_A_ROW: usize = 4;
/// The most definitions that a read asks for after one that timed out.
const MAX_SMALLER_READ: usize = 16;

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum BatchPolicy {
    Normal,
    /// Smaller reads for what one read asked for that timed out. It ended before `until`. When a smaller one times out
    /// as well, what it asked for is read one by one, before `alone_until`.
    Reduced {
        limit: NonZeroUsize,
        until: usize,
        alone_until: usize,
    },
    Yield,
}

/// What an interval reads next: a pass over its missing definitions, and how many at their end were too slow before.
pub(super) struct Queue {
    pub turn: Turn,
    pub alone: usize,
    /// When the first of those may be asked for that rest and aren't in the queue.
    pub rests_until: Option<DateTime<Utc>>,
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
    slow_in_a_row: usize,
    /// Something arrived, or something is missing for a reason that the last capture doesn't have yet.
    has_news: bool,
    /// When the first of the interval's resting definitions may be asked for again.
    rests_until: Option<DateTime<Utc>>,
}

impl Pending {
    pub fn new(owner: &NativeReadContext, route: &str, count: usize, queue: Queue) -> Result<Self> {
        if !owner.has_qualified_local_owner() || !culprit_model::valid_digest(route) || count == 0 {
            return Err(locate_error!(state_failed()));
        }
        let Queue { turn, alone, rests_until } = queue;
        Ok(Self {
            owner: owner.clone(),
            route: route.to_owned(),
            next: 0,
            count,
            turn,
            batches: BatchPolicy::Normal,
            alone,
            slow_in_a_row: 0,
            has_news: false,
            rests_until,
        })
    }

    pub fn ready(&self, now: DateTime<Utc>) -> bool {
        self.next < self.turn.boundary(self.count) && self.turn.within_deadline(now) && !self.server_is_slow()
    }

    /// The pass ended early, and what it didn't ask for is still missing.
    pub fn server_is_slow(&self) -> bool {
        self.batches == BatchPolicy::Yield
    }

    pub fn next_batch(&self) -> NextBatch {
        self.turn.next_batch()
    }

    /// The most definitions that the next read may ask for.
    fn batch_limit(&self) -> usize {
        let together = self.turn.boundary(self.count).min(self.count - self.alone);
        let limit = if self.next < together { together - self.next } else { 1 };
        match self.batches {
            BatchPolicy::Reduced { alone_until, .. } if self.next < alone_until => 1,
            BatchPolicy::Reduced { limit: reduced, .. } => limit.min(reduced.get()),
            _ => limit,
        }
    }

    /// The next pass, if this one is over and its turn has another one. A plan can recompile after its body was read, and
    /// only the new capture knows which versions are still missing. It leaves out what rests.
    pub fn following(&self, now: DateTime<Utc>) -> Option<Turn> {
        let boundary = self.turn.boundary(self.count);
        if !self.turn.within_deadline(now) || self.next != boundary || self.server_is_slow() {
            return None;
        }
        self.turn.following(boundary < self.count)
    }

    /// When the last capture was taken and when to take the next one, if one now could only repeat what that one says:
    /// everything was asked for or the server is slow, nothing arrived, and every reason was known.
    pub fn without_news(&self) -> Result<Option<(DateTime<Utc>, Again)>> {
        if self.has_news {
            return Ok(None);
        }
        let captured = parse_time(&self.owner.observed_from)?;
        let again = match self.rests_until {
            _ if self.server_is_slow() => Some(Again::WhenTheServerAnswers),
            Some(until) if self.complete() => Some(Again::In(until - captured)),
            _ => None,
        };
        Ok(again.map(|again| (captured, again)))
    }

    fn still_missing(&mut self, tried: &Tried) {
        self.has_news |= !tried.was_known;
        self.rests_until = Some(self.rests_until.map_or(tried.rests_until, |until| until.min(tried.rests_until)));
    }

    /// A read that timed out is repeated in smaller ones, and a smaller one definition by definition. So a slow one takes
    /// no other with it. Returns the one that didn't arrive although it was asked for alone.
    fn limited(&mut self, request: &BodyRequest, reason: PayloadUnavailable) -> Result<Option<BodyVersion>> {
        if let [version] = request.versions.as_slice() {
            self.advance(1);
            // One that is too large says nothing about the server.
            self.slow_in_a_row += usize::from(reason == PayloadUnavailable::NotInTime);
            if self.slow_in_a_row > MAX_SLOW_IN_A_ROW {
                self.batches = BatchPolicy::Yield;
            }
            return Ok(Some(version.clone()));
        }
        let first = request.statements().next().ok_or_else(|| locate_error!(state_failed()))?;
        let end = self.next + request.versions.len();
        self.batches = match self.batches {
            BatchPolicy::Reduced { limit, until, .. } => {
                BatchPolicy::Reduced { limit, until: until.max(end), alone_until: end }
            }
            _ => {
                let limit = NonZeroUsize::new((first.len() / 2).min(MAX_SMALLER_READ)).unwrap_or(NonZeroUsize::MIN);
                BatchPolicy::Reduced { limit, until: end, alone_until: self.next }
            }
        };
        Ok(None)
    }

    fn arrived(&mut self, count: usize) {
        self.slow_in_a_row = 0;
        self.has_news = true;
        self.advance(count);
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
            || matches!(self.batches, BatchPolicy::Reduced { limit, until, alone_until }
                if limit.get() > self.count / 2 || until <= self.next || until > boundary || alone_until > until)
            || self.alone > self.count
            || self.slow_in_a_row > self.next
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
            if matches!(failure.outcome, Outcome::NotStarted | Outcome::AdmissionExpired) {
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
                    stop @ (CollectionStop::TimedOut | CollectionStop::ByteLimit),
                ) => {
                    let too_large = stop == CollectionStop::ByteLimit;
                    let reason = if too_large { PayloadUnavailable::Oversized } else { PayloadUnavailable::NotInTime };
                    let priority = pending.next_batch() == NextBatch::TopQueries;
                    let alone = pending.limited(&request, reason)?;
                    if pending.server_is_slow() {
                        checkpoint.slow.server_is_slow(now);
                    }
                    if let Some(requested) = alone {
                        let missing = MissingBody { version: requested, priority };
                        pending.still_missing(&checkpoint.slow.failed(&missing, reason, now));
                        let requested = missing.version;
                        let unread = vec![BodyRead { requested, observed: None }];
                        journal.settle_definitions(&job.key, &route, offset, checkpoint, unread).await?;
                    } else {
                        journal.save(&job.key, checkpoint).await?;
                    }
                }
                _ => {}
            }
            return Ok(failure);
        }
    };
    let results = batch.reads;
    request.validate_results(&results)?;
    pending.arrived(results.len());
    let next = pending.next_batch();
    request.versions.iter().for_each(|version| checkpoint.slow.was_read(version));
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

    use PayloadUnavailable::NotInTime;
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
        Queue { turn, alone: 0, rests_until: None }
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

    /// So many texts that fit into one statement.
    fn texts(now: DateTime<Utc>, count: usize) -> BodyRequest {
        let versions = (0..count).map(|id| BodyVersion {
            kind: BodyKind::Query,
            source_bytes: 1024,
            ..plan_request(now, &id.to_string()).versions.remove(0)
        });
        BodyRequest { versions: versions.collect(), ..plan_request(now, "1") }
    }

    #[test]
    fn a_read_that_timed_out_is_repeated_in_parts_until_the_slow_one_is_alone() {
        let now = super::super::parse_time("2026-12-01T10:00:00Z").unwrap();
        let mut pending = Pending::new(&context(true), &digest(b"route"), 100, whole(first(now))).unwrap();
        assert_eq!(pending.batch_limit(), 100);
        assert_eq!(pending.limited(&texts(now, 40), NotInTime).unwrap(), None);
        for (start, slow) in [(0, 3), (16, 31)] {
            let mut pending = reopened(&pending);
            pending.arrived(start);
            assert_eq!((pending.next, pending.batch_limit()), (start, 16));
            assert_eq!(pending.limited(&texts(now, 16), NotInTime).unwrap(), None);
            for next in start..start + 16 {
                pending = reopened(&pending);
                assert_eq!((pending.next, pending.batch_limit()), (next, 1));
                if next == slow {
                    let request = texts(now, 1);
                    assert_eq!(pending.limited(&request, NotInTime).unwrap().as_ref(), request.versions.first());
                } else {
                    pending.arrived(1);
                }
            }
            assert_eq!((pending.next, pending.batch_limit()), (start + 16, 16), "the next part isn't smaller");
            assert!(pending.ready(now) && !pending.ready(now + TimeDelta::minutes(12)));
        }
        // Only what the first read asked for is read in small parts.
        pending.arrived(39);
        assert_eq!(reopened(&pending).batch_limit(), 16);
        pending.arrived(1);
        assert_eq!(reopened(&pending).batch_limit(), 60);
    }

    #[test]
    fn a_smaller_read_may_reach_further_than_the_one_that_timed_out() {
        let now = super::super::parse_time("2026-12-01T10:00:00Z").unwrap();
        let mut pending = Pending::new(&context(true), &digest(b"route"), 100, whole(first(now))).unwrap();
        pending.limited(&texts(now, 40), NotInTime).unwrap();
        pending.arrived(32);
        pending.limited(&texts(now, 16), NotInTime).unwrap();
        for _ in 32..48 {
            pending = reopened(&pending);
            assert_eq!(pending.batch_limit(), 1);
            pending.arrived(1);
        }
        assert_eq!((pending.next, pending.batch_limit()), (48, 52));
    }

    #[test]
    fn a_large_plan_has_a_statement_of_its_own_and_is_read_alone_after_one_timeout() {
        let now = super::super::parse_time("2026-12-01T10:00:00Z").unwrap();
        let mut pending = Pending::new(&context(true), &digest(b"route"), 10, whole(first(now))).unwrap();
        assert_eq!(pending.limited(&plans(now, &["1", "2", "3"]), NotInTime).unwrap(), None);
        for next in 0..3 {
            pending = reopened(&pending);
            assert_eq!((pending.next, pending.batch_limit()), (next, 1));
            pending.limited(&plan_request(now, "1"), NotInTime).unwrap().unwrap();
        }
        assert_eq!((pending.next, pending.batch_limit()), (3, 7));
    }

    #[test]
    fn a_server_that_delivers_nothing_ends_the_pass_and_four_slow_ones_do_not() {
        let now = super::super::parse_time("2026-12-01T10:00:00Z").unwrap();
        let mut pending = Pending::new(&context(true), &digest(b"route"), 40, whole(first(now))).unwrap();
        for id in ["1", "2", "3", "4"] {
            pending.limited(&plan_request(now, id), NotInTime).unwrap().unwrap();
            pending = reopened(&pending);
            assert!(pending.ready(now) && !pending.server_is_slow());
        }
        pending.arrived(1);
        for id in ["6", "7", "8", "9", "10"] {
            assert!(pending.ready(now));
            pending.limited(&plan_request(now, id), NotInTime).unwrap().unwrap();
        }
        let pending = reopened(&pending);
        assert!(!pending.ready(now) && pending.server_is_slow());
        assert_eq!(pending.next, 10, "the last one has had its try too");
        assert!(pending.following(now).is_none());
    }

    #[test]
    fn a_pass_in_vain_waits_without_another_capture_and_anything_new_is_published() {
        let now = super::super::parse_time("2026-12-01T10:00:00Z").unwrap();
        let captured = super::super::parse_time("2020-01-01T00:00:00Z").unwrap();
        let known = |hours| Tried { rests_until: now + TimeDelta::hours(hours), was_known: true };
        let of = |count, rests_until| {
            let queue = Queue { turn: first(now), alone: count, rests_until };
            Pending::new(&context(true), &digest(b"route"), count, queue).unwrap()
        };
        let vain = |pending: &mut Pending, tried: &Tried| {
            pending.limited(&plan_request(now, "1"), NotInTime).unwrap().unwrap();
            pending.still_missing(tried);
            *pending = reopened(pending);
        };
        // The first rest that ends brings the interval back, also when that one wasn't asked for now.
        for (left_out, hours) in [(None, 2), (Some(3), 2), (Some(1), 1)] {
            let mut pending = of(2, left_out.map(|hours| now + TimeDelta::hours(hours)));
            assert_eq!(pending.without_news().unwrap(), None, "nothing was asked for yet");
            vain(&mut pending, &known(2));
            assert_eq!(pending.without_news().unwrap(), None, "one is left");
            vain(&mut pending, &known(4));
            let again = Again::In(now + TimeDelta::hours(hours) - captured);
            assert_eq!(pending.without_news().unwrap(), Some((captured, again)));
        }
        // A reason that no capture has yet, and one that arrived.
        let mut first_time = of(1, None);
        vain(&mut first_time, &Tried { was_known: false, ..known(1) });
        assert_eq!(first_time.without_news().unwrap(), None);
        let mut one_arrived = of(2, None);
        one_arrived.arrived(1);
        vain(&mut one_arrived, &known(1));
        assert_eq!(one_arrived.without_news().unwrap(), None);
        // A slow server ends the pass, whatever is left of it.
        let mut slow_server = of(9, None);
        for _ in 0..5 {
            assert_eq!(slow_server.without_news().unwrap(), None);
            vain(&mut slow_server, &known(1));
        }
        assert_eq!(slow_server.without_news().unwrap(), Some((captured, Again::WhenTheServerAnswers)));
    }

    #[test]
    fn bodies_that_are_too_large_do_not_make_the_server_slow() {
        let now = super::super::parse_time("2026-12-01T10:00:00Z").unwrap();
        let mut pending = Pending::new(&context(true), &digest(b"route"), 40, whole(first(now))).unwrap();
        for id in 0..10 {
            pending.limited(&plan_request(now, &id.to_string()), PayloadUnavailable::Oversized).unwrap().unwrap();
        }
        assert!(pending.ready(now) && !pending.server_is_slow());
    }

    #[test]
    fn a_server_that_delivers_nothing_gets_no_second_pass() {
        let now = super::super::parse_time("2026-12-01T10:00:00Z").unwrap();
        let mut pending = Pending::new(&context(true), &digest(b"route"), 5, whole(first(now))).unwrap();
        for id in ["1", "2", "3", "4"] {
            pending.limited(&plan_request(now, id), NotInTime).unwrap().unwrap();
        }
        let mut one_arrives = reopened(&pending);
        one_arrives.arrived(1);
        assert!(one_arrives.complete() && one_arrives.following(now).is_some());
        pending.limited(&plan_request(now, "5"), NotInTime).unwrap().unwrap();
        assert!(pending.complete() && pending.following(now).is_none());
    }

    #[test]
    fn what_was_slow_before_is_read_alone_after_the_others() {
        let now = super::super::parse_time("2026-12-01T10:00:00Z").unwrap();
        let queue = Queue { turn: first(now), alone: 2, rests_until: None };
        let mut pending = Pending::new(&context(true), &digest(b"route"), 10, queue).unwrap();
        assert_eq!(pending.batch_limit(), 8);
        pending.arrived(8);
        for next in [8, 9] {
            assert_eq!((pending.next, pending.batch_limit()), (next, 1));
            pending.arrived(1);
        }
        assert!(pending.complete());

        // The same goes for the top queries.
        let mut top = missing(&plans(now, &["7", "8", "9"]));
        top.iter_mut().for_each(|entry| entry.priority = true);
        let turn = Turn::first(&plan_request(now, "7").interval, now, &top).unwrap();
        let queue = Queue { turn, alone: 1, rests_until: None };
        let mut pending = Pending::new(&context(true), &digest(b"route"), 5, queue).unwrap();
        assert_eq!((pending.batch_limit(), pending.next_batch()), (3, NextBatch::TopQueries));
        let queue = Queue { turn, alone: 1, rests_until: None };
        let mut alone = Pending::new(&context(true), &digest(b"route"), 3, queue).unwrap();
        assert_eq!(alone.batch_limit(), 2);
        alone.arrived(2);
        assert_eq!(alone.batch_limit(), 1);
        // They are published before anything else is read, and the others follow.
        pending.arrived(2);
        assert!(pending.ready(now) && pending.following(now).is_none());
        pending.arrived(1);
        assert!(!pending.ready(now));
        assert_eq!(pending.following(now).unwrap().next_batch(), NextBatch::Rest);
        assert!(pending.following(now + TimeDelta::minutes(12)).is_none());
    }

    #[test]
    fn a_recompile_after_the_body_read_gets_one_refresh_without_renewing_the_turn() {
        let now = super::super::parse_time("2026-12-01T10:00:00Z").unwrap();
        let mut pending = Pending::new(&context(true), &digest(b"route"), 1, whole(first(now))).unwrap();
        pending.next = 1;
        let refresh = pending.following(now + TimeDelta::minutes(1)).unwrap();
        let mut retry = Pending::new(&context(true), &digest(b"route"), 1, whole(refresh)).unwrap();
        assert!(!retry.ready(now + TimeDelta::minutes(12)));
        retry.next = 1;
        assert!(retry.following(now).is_none());
    }
}
