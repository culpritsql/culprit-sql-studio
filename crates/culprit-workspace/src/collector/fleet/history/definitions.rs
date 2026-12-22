//! Queue only after the counter capture has committed. Each batch owns a separate
//! admission. A fresh capture must still prove every version before publication.
use super::turn::Turn;
use super::{
    AdmittedBackend, Checkpoint, FleetJournal, FleetWork, Job, Outcome, WorkResult, metadata_failure, metadata_result,
    state_failed,
};
use chrono::{DateTime, Utc};
use culprit_model::{Result, TelemetryInterval, locate_error};
use culprit_protocol::{
    CollectionStop, NativeReadContext,
    query_definitions::hydration::{BodyRequest, BodyVersion, MissingBody},
};
use serde::{Deserialize, Serialize};
use std::num::NonZeroUsize;

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum BatchPolicy {
    Normal,
    Reduced(NonZeroUsize),
    Postpone(BodyVersion),
    Yield,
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
}

impl Pending {
    pub fn new(owner: &NativeReadContext, route: &str, count: usize, turn: Turn) -> Result<Self> {
        if !owner.has_qualified_local_owner() || !culprit_model::valid_digest(route) || count == 0 {
            return Err(locate_error!(state_failed()));
        }
        Ok(Self { owner: owner.clone(), route: route.to_owned(), next: 0, count, turn, batches: BatchPolicy::Normal })
    }

    pub fn ready(&self, now: DateTime<Utc>) -> bool {
        self.next < self.turn.boundary(self.count)
            && self.turn.within_deadline(now)
            && matches!(self.batches, BatchPolicy::Normal | BatchPolicy::Reduced(_))
    }

    // A verified header decides what is still missing after a failed read.
    // Leave one isolated slow body out of this last pass only. The capture
    // keeps its gap and reconciliation can retry it on the next turn.
    pub fn requeue(&self, now: DateTime<Utc>, missing: &mut Vec<MissingBody>) -> Option<Turn> {
        if missing.is_empty() || !self.turn.within_deadline(now) {
            return None;
        }
        if let BatchPolicy::Postpone(slow) = &self.batches {
            let last = self.turn.last_pass()?;
            missing.retain(|entry| !entry.version.is_revision_of(slow));
            return (!missing.is_empty()).then_some(last);
        }
        if self.next != self.turn.boundary(self.count) {
            return None;
        }
        // A plan can recompile after its body read. Only the new capture
        // knows which versions still need to be fetched.
        self.turn.following()
    }

    // Keep the ordinal on a confirmed timeout. Give smaller requests one chance
    // before revisiting the interval with the bodies already proved.
    fn limited(&mut self, request: &BodyRequest) -> Result<()> {
        if let [isolated] = request.versions.as_slice() {
            self.batches =
                if self.can_postpone() { BatchPolicy::Postpone(isolated.clone()) } else { BatchPolicy::Yield };
        } else {
            let first = request.statements().next().ok_or_else(|| locate_error!(state_failed()))?;
            self.reduce(first.len());
        }
        Ok(())
    }

    fn can_postpone(&self) -> bool {
        self.next < self.turn.boundary(self.count)
            && self.count.saturating_sub(self.next) > 1
            && self.turn.last_pass().is_some()
    }

    fn reduce(&mut self, attempted: usize) {
        self.batches = match self.batches {
            BatchPolicy::Normal => BatchPolicy::Reduced(NonZeroUsize::new(attempted / 2).unwrap_or(NonZeroUsize::MIN)),
            _ => BatchPolicy::Yield,
        };
    }

    pub fn complete(&self) -> bool {
        self.next == self.count
    }

    pub fn validate(&self, target: &culprit_protocol::CollectionTarget) -> Result<()> {
        let boundary = self.turn.boundary(self.count);
        if self.next > boundary
            || boundary > self.count
            || self.count == 0
            || matches!(self.batches, BatchPolicy::Reduced(limit) if limit.get() > self.count / 2)
            || matches!(&self.batches, BatchPolicy::Postpone(key) if !key.is_valid() || !self.can_postpone())
            || !self.owner.has_qualified_local_owner()
            || &self.owner.target != target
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
    versions.truncate(pending.turn.boundary(pending.count) - offset);
    if let BatchPolicy::Reduced(limit) = pending.batches {
        versions.truncate(limit.get());
    }
    let request = BodyRequest { owner: pending.owner.clone(), interval, versions, budget };
    request.validate()?;
    let batch = match backend.definitions(&job.connection, &request, &route).await {
        Ok(results) => results,
        Err(error) => {
            // Validate settlement before mutating durable progress.
            let failure = metadata_failure(backend, job, FleetWork::ReadDefinitions, error)?;
            if matches!(failure.outcome, Outcome::NotStarted) {
                return Ok(failure);
            }
            match failure.event.status {
                culprit_protocol::CollectionStatus::Incomplete(CollectionStop::SourceChanged) => {
                    checkpoint.history = None;
                    journal.queue_definitions(&job.key, checkpoint, Vec::new()).await?;
                }
                culprit_protocol::CollectionStatus::Incomplete(
                    CollectionStop::TimedOut | CollectionStop::ByteLimit,
                ) => {
                    pending.limited(&request)?;
                    journal.save(&job.key, checkpoint).await?;
                }
                _ => {}
            }
            return Ok(failure);
        }
    };
    let results = batch.reads;
    request.validate_results(&results)?;
    pending.next += results.len();
    journal.settle_definitions(&job.key, &route, offset, checkpoint, results).await?;
    let mut progress = metadata_result(job, FleetWork::ReadDefinitions, true);
    progress.outcome = Outcome::ContinueBatch;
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
        Turn::first(&interval, now, &[], 250).unwrap()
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
        let turn = Turn::first(&interval, now, &[], 250).unwrap();
        let mut pending = Pending::new(&context(true), &digest(b"route"), 2, turn).unwrap();
        assert!(pending.ready(now + TimeDelta::seconds(31)));
        pending.next = 1;
        let checkpoint = serde_json::to_vec(&pending).unwrap();
        let pending: Pending = serde_json::from_slice(&checkpoint).unwrap();
        assert!(pending.ready(now + TimeDelta::seconds(62)));
        assert!(!pending.ready(now + TimeDelta::minutes(12)));
    }

    #[test]
    fn slow_batches_keep_their_ordinal_and_yield_before_a_new_interval_can_starve() {
        let now = super::super::parse_time("2026-12-01T10:00:00Z").unwrap();
        let mut pending = Pending::new(&context(true), &digest(b"route"), 10, first(now)).unwrap();
        pending.next = 2;
        pending.reduce(8);
        let mut pending: Pending = serde_json::from_slice(&serde_json::to_vec(&pending).unwrap()).unwrap();
        assert_eq!(pending.next, 2);
        assert!(pending.ready(now));
        assert_eq!(pending.batches, BatchPolicy::Reduced(NonZeroUsize::new(4).unwrap()));
        assert!(!pending.ready(now + TimeDelta::minutes(12)));
        pending.reduce(4);
        assert_eq!(pending.next, 2);
        assert!(!pending.ready(now));
        assert!(!pending.complete());
        let mut missing =
            vec![MissingBody { version: plan_request(now, "7").versions.pop().unwrap(), priority: false }];
        assert!(pending.requeue(now, &mut missing).is_none());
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

    #[test]
    fn a_single_slow_plan_yields_without_advancing_or_retrying_the_same_statement() {
        let now = super::super::parse_time("2026-12-01T10:00:00Z").unwrap();
        let mut pending = Pending::new(&context(true), &digest(b"route"), 1, first(now)).unwrap();
        pending.limited(&plan_request(now, "7")).unwrap();
        assert_eq!(pending.batches, BatchPolicy::Yield);
        assert_eq!(pending.next, 0);
        assert!(!pending.ready(now));
    }

    #[test]
    fn one_slow_priority_plan_cannot_block_the_rest_or_replenish_its_time_on_restart() {
        let now = super::super::parse_time("2026-12-01T10:00:00Z").unwrap();
        let request = plan_request(now, "7");
        let mut missing = ["7", "8", "9"]
            .into_iter()
            .map(|id| MissingBody { version: plan_request(now, id).versions.pop().unwrap(), priority: id == "7" })
            .collect::<Vec<_>>();
        let turn = Turn::first(&request.interval, now, &missing, 2).unwrap();
        let route = digest(b"route");
        let mut pending = Pending::new(&request.owner, &route, missing.len(), turn).unwrap();
        assert_eq!(turn.boundary(3), 1);
        pending.limited(&request).unwrap();
        let pending: Pending = serde_json::from_slice(&serde_json::to_vec(&pending).unwrap()).unwrap();
        pending.validate(&request.owner.target).unwrap();
        assert_eq!(pending.next, 0);
        assert!(!pending.ready(now));
        let mut only_slow = missing[..1].to_vec();
        assert!(pending.requeue(now, &mut only_slow).is_none());
        missing[0].version.digest = digest(b"another revision");
        let last = pending.requeue(now + TimeDelta::minutes(1), &mut missing).unwrap();
        assert_eq!(missing.iter().map(|m| m.version.native_id.as_str()).collect::<Vec<_>>(), ["8", "9"]);
        let mut remaining = Pending::new(&request.owner, &route, missing.len(), last).unwrap();
        assert!(remaining.ready(now + TimeDelta::minutes(2)));
        assert!(!remaining.ready(now + TimeDelta::minutes(12)));
        remaining.limited(&plan_request(now, "8")).unwrap();
        assert!(!remaining.ready(now));
        assert!(remaining.requeue(now, &mut missing).is_none());
    }

    #[test]
    fn a_recompile_after_the_body_read_gets_one_refresh_without_renewing_the_turn() {
        let now = super::super::parse_time("2026-12-01T10:00:00Z").unwrap();
        let mut pending = Pending::new(&context(true), &digest(b"route"), 1, first(now)).unwrap();
        pending.next = 1;
        assert!(pending.requeue(now, &mut Vec::new()).is_none());
        let mut missing =
            vec![MissingBody { version: plan_request(now, "7").versions.pop().unwrap(), priority: false }];
        let refresh = pending.requeue(now + TimeDelta::minutes(1), &mut missing).unwrap();
        let mut retry = Pending::new(&context(true), &digest(b"route"), 1, refresh).unwrap();
        assert!(!retry.ready(now + TimeDelta::minutes(12)));
        retry.next = 1;
        assert!(retry.requeue(now, &mut missing).is_none());
    }
}
