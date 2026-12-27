//! Interpret the retained point once. Task units never substitute for assigned-worker identities.
use super::*;
use culprit_protocol::derived_diagnosis::participants::{DerivedHolding, HeldAmount, HeldUnit};
use std::{cmp::Reverse, collections::BTreeMap};

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum WorkerContributionKind {
    AssignedParallelWorkers,
    PreemptiveAssignedWorkers,
    LockWaitingAssignedWorkers,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct WorkerContribution {
    pub request: ActivityKey,
    pub kind: WorkerContributionKind,
    /// Some only for a native scheduler with independently positive queue evidence at this same point.
    pub queue_scheduler_id: Option<u32>,
    /// Distinct reciprocally associated worker addresses at the original point. Not CPU demand/live DOP.
    pub assigned_workers: u32,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct WorkerBlockingContribution<Owner> {
    pub affected: ActivityKey,
    pub owner: Owner,
    pub assigned_waiting_workers: u32,
    pub queue_scheduler_id: u32,
}
/// How many workers one request had on the schedulers with a queue.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct RequestWorkers {
    pub request: ActivityKey,
    pub assigned_workers: u32,
}

/// Who has the workers that the others wait for, as far as one read shows it. `total` counts the workers of all checked
/// requests on the schedulers with a queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkerHolder<'a, Owner> {
    /// More than half of the workers wait for locks of this session, or for somebody who waits for it.
    Blocker { owner: &'a Owner, workers: u32, total: u32 },
    /// No request has more workers than this one.
    Request { request: &'a ActivityKey, workers: u32, total: u32 },
    /// Every request has a single worker, so only all of them together explain the queue.
    ManyRequests { requests: u32 },
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct WorkerStarvationEvidence<Owner> {
    pub observed_tasks: u32,
    pub assigned_workers: u32,
    pub observed_threadpool_waits: u32,
    pub unassigned_threadpool_waits: u32,
    /// How long one of these waits had lasted at most. New connections are among them.
    pub longest_unassigned_wait_ms: Option<Counter>,
    pub affected_requests: Vec<ActivityKey>,
    pub impacted_schedulers: Vec<u32>,
    /// The checked requests with workers on these schedulers, those with the most workers first.
    pub request_workers: Vec<RequestWorkers>,
    pub contributions: Vec<WorkerContribution>,
    pub blocking: Vec<WorkerBlockingContribution<Owner>>,
    pub tasks_limited: bool,
    pub waits_limited: bool,
    pub partly_visible: bool,
    pub unqualified_requests: u32,
    pub unverified_worker_bindings: u32,
}
impl<Owner: WorkerBlockingOwner> WorkerStarvationEvidence<Owner> {
    /// Rebuild the same authority index for both native and captured requests, after validating the whole point.
    pub fn from_point<Request: WorkerRequestObservation<BlockingOwner = Owner>>(
        point: &MssqlWorkerStarvationPoint<Request>,
    ) -> Result<Self> {
        Self::with_session_authority(point, RequestObservation::has_established_session)
    }

    pub(super) fn with_session_authority<Request: WorkerRequestObservation<BlockingOwner = Owner>>(
        point: &MssqlWorkerStarvationPoint<Request>,
        has_authority: impl Fn(&Request) -> bool,
    ) -> Result<Self> {
        if !point.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        let sessions = ActivityIndex::with_authority(point.requests.iter().map(|row| &row.observation), has_authority)?;
        // An owner that runs nothing now has no request here. The server still names it with its login, and only a
        // contradiction in this point takes that away.
        let is_contradicted = |owner: &NativeActivityIdentity| {
            let is_another = |known: &NativeActivityIdentity| known.id == owner.id && known != owner;
            sessions.session_generation_is_disqualified(owner) || sessions.by_session().keys().any(is_another)
        };
        let impacted = point
            .tasks
            .iter()
            .filter(|task| {
                task.state == "PENDING" || task.scheduler_work_queue_count.is_some_and(|tasks| tasks.get() > 0)
            })
            .filter_map(|task| task.scheduler_id)
            .chain(point.threadpool_waits.iter().filter_map(|wait| wait.scheduler_id))
            .collect::<BTreeSet<_>>();
        let mut affected = BTreeSet::new();
        let mut qualified = BTreeSet::new();
        let mut request_workers = Vec::new();
        let mut contributions = Vec::new();
        let mut blocking = Vec::new();
        for request in point.requests.iter().filter(|row| row.is_qualified()) {
            let request = &request.observation;
            if !sessions.has_session_generation_authority(&request.key().session) {
                continue;
            }
            qualified.insert(request.key());
            if request.is_worker_queue_wait() {
                affected.insert(request.key().clone());
            }
            let assigned = point
                .tasks
                .iter()
                .filter(|task| task.request.as_ref() == Some(request.key()) && task.assigned_worker().is_some())
                .collect::<Vec<_>>();
            let schedules = assigned
                .iter()
                .map(|task| task.scheduler_id.filter(|id| impacted.contains(id)))
                .collect::<BTreeSet<_>>();
            let in_the_way = assigned.iter().filter(|task| task.scheduler_id.is_some_and(|id| impacted.contains(&id)));
            let assigned_workers = in_the_way.count() as u32;
            if assigned_workers > 0 {
                request_workers.push(RequestWorkers { request: request.key().clone(), assigned_workers });
            }
            for scheduler in schedules {
                let local = assigned
                    .iter()
                    .filter(|task| task.scheduler_id.filter(|id| impacted.contains(id)) == scheduler)
                    .copied()
                    .collect::<Vec<_>>();
                for kind in [
                    WorkerContributionKind::AssignedParallelWorkers,
                    WorkerContributionKind::PreemptiveAssignedWorkers,
                    WorkerContributionKind::LockWaitingAssignedWorkers,
                ] {
                    let count = local
                        .iter()
                        .filter(|task| match kind {
                            WorkerContributionKind::AssignedParallelWorkers => {
                                task.execution_context_id.is_some_and(|id| id > 0)
                            }
                            WorkerContributionKind::PreemptiveAssignedWorkers => {
                                task.assigned_worker().is_some_and(|worker| worker.is_preemptive == Some(true))
                            }
                            WorkerContributionKind::LockWaitingAssignedWorkers => {
                                task.wait.as_ref().is_some_and(|wait| mssql_lock_wait_type(&wait.native_type))
                            }
                        })
                        .count() as u32;
                    if count > 0 {
                        contributions.push(WorkerContribution {
                            request: request.key().clone(),
                            kind,
                            assigned_workers: count,
                            queue_scheduler_id: scheduler,
                        });
                    }
                }
                // A victim holding a worker is not itself the blocking owner. Unknown/MARS acquiring SQL stays unavailable.
                if let Some(scheduler) = scheduler {
                    for owner in request.lock_owners() {
                        let Some(session) = owner.session() else { continue };
                        if session == request.key().session || is_contradicted(&session) {
                            continue;
                        }
                        // Parallel tasks may wait on different owners than the request coordinator. Only
                        // a task's own native blocking-session ID may connect its held worker to this owner.
                        let held = local
                            .iter()
                            .filter(|task| {
                                task.wait.as_ref().is_some_and(|wait| {
                                    mssql_lock_wait_type(&wait.native_type)
                                        && wait.blocking_session_id.map(|id| id.to_string()).as_deref()
                                            == Some(session.id.as_str())
                                })
                            })
                            .count() as u32;
                        if held == 0 {
                            continue;
                        }
                        blocking.push(WorkerBlockingContribution {
                            affected: request.key().clone(),
                            owner: owner.clone(),
                            assigned_waiting_workers: held,
                            queue_scheduler_id: scheduler,
                        });
                    }
                }
            }
        }
        // Among equals the order of the point stays.
        request_workers.sort_by_key(|row| Reverse(row.assigned_workers));
        let place = |request: &ActivityKey| request_workers.iter().position(|row| row.request == *request);
        contributions.sort_by_cached_key(|row: &WorkerContribution| place(&row.request).unwrap_or(usize::MAX));
        let (mut unassigned, mut longest_unassigned) = (0, None);
        for wait in &point.threadpool_waits {
            // The separate THREADPOOL census cannot restore a session generation
            // that the complete request point has already disqualified.
            if let Some(key) = wait.request.as_ref().filter(|key| qualified.contains(*key)) {
                affected.insert(key.clone());
            } else {
                unassigned += 1;
                longest_unassigned = longest_unassigned.max(wait.elapsed_ms);
            }
        }
        Ok(Self {
            observed_tasks: point.tasks.len() as u32,
            assigned_workers: point.tasks.iter().filter(|task| task.assigned_worker().is_some()).count() as u32,
            observed_threadpool_waits: point.threadpool_waits.len() as u32,
            unassigned_threadpool_waits: unassigned,
            longest_unassigned_wait_ms: longest_unassigned,
            affected_requests: affected.into_iter().collect(),
            impacted_schedulers: impacted.into_iter().collect(),
            request_workers,
            contributions,
            blocking,
            tasks_limited: point.tasks_limited,
            waits_limited: point.waits_limited,
            partly_visible: point.partly_visible,
            unqualified_requests: (point.requests.len() - qualified.len()) as u32,
            unverified_worker_bindings: point.tasks.iter().filter(|task| task.worker_binding_unavailable()).count()
                as u32,
        })
    }

    /// The workers of all checked requests on the schedulers with a queue. The server can have more of them.
    fn checked_workers(&self) -> u32 {
        self.request_workers.iter().map(|row| row.assigned_workers).sum()
    }

    /// How many workers this request had on the schedulers with a queue.
    pub(crate) fn held_by(&self, request: &ActivityKey) -> DerivedHolding {
        let Some(row) = self.request_workers.iter().find(|row| row.request == *request) else {
            return DerivedHolding::NotMeasured;
        };
        let workers = |count: u32| Counter::new(count.into());
        let total = Some(workers(self.checked_workers()));
        DerivedHolding::Measured(HeldAmount::new(workers(row.assigned_workers), total, HeldUnit::Workers))
    }

    pub fn holder(&self) -> Option<WorkerHolder<'_, Owner>> {
        let total = self.checked_workers();
        let (mut behind, mut counted) = (BTreeMap::new(), BTreeSet::new());
        for edge in &self.blocking {
            let is_new = counted.insert((&edge.affected, edge.queue_scheduler_id, edge.owner.session()));
            if let Some((session, owner)) = self.last_owner(&edge.owner).filter(|_| is_new) {
                behind.entry(session).or_insert((0, owner)).0 += edge.assigned_waiting_workers;
            }
        }
        if let Some((workers, owner)) = behind.into_values().max_by_key(|(workers, _)| *workers)
            && 2 * workers > total
        {
            return Some(WorkerHolder::Blocker { owner, workers, total });
        }
        let first = self.request_workers.first()?;
        if first.assigned_workers > 1 {
            return Some(WorkerHolder::Request { request: &first.request, workers: first.assigned_workers, total });
        }
        (total > 1).then_some(WorkerHolder::ManyRequests { requests: total })
    }

    /// Whoever has a lock can wait for another one. This is who waits for nobody at the end. In a circle there is no end.
    fn last_owner<'a>(&'a self, mut owner: &'a Owner) -> Option<(NativeActivityIdentity, &'a Owner)> {
        let mut seen = BTreeSet::new();
        loop {
            let session = owner.session()?;
            let Some(next) = self.blocking.iter().find(|edge| edge.affected.session == session) else {
                return Some((session, owner));
            };
            if !seen.insert(session) {
                return None;
            }
            owner = &next.owner;
        }
    }

    pub fn is_valid(&self) -> bool {
        let mut affected = BTreeSet::new();
        let mut with_workers = BTreeSet::new();
        let mut contributions = BTreeSet::new();
        self.observed_tasks as usize <= MAX_WORKER_TASKS
            && self.assigned_workers <= self.observed_tasks
            && self.observed_threadpool_waits as usize <= MAX_WORKER_WAITERS
            && self.unassigned_threadpool_waits <= self.observed_threadpool_waits
            && (self.unassigned_threadpool_waits > 0 || self.longest_unassigned_wait_ms.is_none())
            && self.affected_requests.len() <= MAX_WORKER_REQUESTS
            && self.affected_requests.iter().all(|key| key.is_valid() && key.request.is_some() && affected.insert(key))
            && self.request_workers.len() <= MAX_WORKER_REQUESTS
            && self.request_workers.iter().all(|row| {
                row.request.is_valid()
                    && row.request.request.is_some()
                    && row.assigned_workers > 0
                    && with_workers.insert(&row.request)
            })
            && self.request_workers.iter().map(|row| row.assigned_workers).sum::<u32>() <= self.assigned_workers
            && self.request_workers.windows(2).all(|pair| pair[0].assigned_workers >= pair[1].assigned_workers)
            && self.contributions.len() <= 3 * MAX_WORKER_REQUESTS
            && self.contributions.iter().all(|row| {
                row.request.is_valid()
                    && row.request.request.is_some()
                    && row.assigned_workers > 0
                    && row.assigned_workers <= self.assigned_workers
                    && row.queue_scheduler_id.is_none_or(|id| self.impacted_schedulers.contains(&id))
                    && contributions.insert((&row.request, row.kind as u8, row.queue_scheduler_id))
            })
            && self.impacted_schedulers.len() <= MAX_WORKER_TASKS + MAX_WORKER_WAITERS
            && self.impacted_schedulers.windows(2).all(|pair| pair[0] < pair[1])
            && self.blocking.len() <= MAX_WORKER_TASKS
            && self.blocking.iter().all(|row| {
                row.affected.is_valid()
                    && row.owner.is_valid()
                    && row.owner.session().is_some()
                    && row.assigned_waiting_workers > 0
                    && row.assigned_waiting_workers <= self.assigned_workers
                    && self.impacted_schedulers.contains(&row.queue_scheduler_id)
            })
            && self.unverified_worker_bindings <= self.observed_tasks
            && self.unqualified_requests as usize <= MAX_WORKER_REQUESTS
    }
}

#[cfg(test)]
mod tests;
