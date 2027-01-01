//! One bounded native worker/task point. Assigned workers, pending tasks and waiters keep different units.
//! Native addresses are capture-local locators; neither task counts nor parallel reservations establish live DOP.
use super::{
    participant::RequestObservation,
    task_space::{TaskRequestCheck, TaskRequestContext},
};
use crate::row::{is_address, is_bigint, is_nonzero_address};
use culprit_model::{
    ActivityKey, NativeActivityIdentity, Result, SharedResourceIdentity, SharedResourceKind, SourceFailure,
    coverage::{SourcePart, WhyPartial},
    plan::digest,
    time::ObservationBounds,
};
use culprit_model::{Counter, coverage::HiddenStart};
use culprit_protocol::source_read::SourceReadExecutionScope;
use culprit_protocol::{
    CollectionStop, CollectionTarget, NativeReadContext,
    activity::{ActivityFrameEntry, ActivityIndex, RequestWork},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

mod evidence;
pub mod report;
pub use evidence::{
    RequestWorkers, WorkerBlockingContribution, WorkerContribution, WorkerContributionKind, WorkerHolder,
    WorkerStarvationEvidence,
};

pub(crate) fn worker_point_key(context: &NativeReadContext, observed_at: &str) -> Result<String> {
    serde_json::to_vec(&("mssql-worker-starvation-point-v1", context, observed_at))
        .map(|bytes| digest(&bytes))
        .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
}

/// What has workers of its own: a server, a node of a Hyperscale database or an elastic pool.
pub const WORKER_SCOPES: &[SharedResourceKind] =
    &[SharedResourceKind::Instance, SharedResourceKind::Node, SharedResourceKind::Pool];

fn is_worker_scope(resource: &SharedResourceIdentity) -> bool {
    resource.engine == crate::ID && WORKER_SCOPES.contains(&resource.kind)
}

pub enum WorkerReadScope {
    Local(culprit_protocol::LocalResourceReadScope),
    Shared(culprit_protocol::SharedResourceReadScope),
}

impl WorkerReadScope {
    pub fn for_target(target: &CollectionTarget, execution: &SourceReadExecutionScope) -> Result<Self> {
        let scope = match execution {
            SourceReadExecutionScope::Local(local) => Self::Local(local.clone()),
            SourceReadExecutionScope::Shared(shared) => Self::Shared(shared.clone()),
        };
        if !scope.is_valid() || execution.target() != *target {
            return Err(CollectionStop::InvalidPage.error());
        }
        Ok(scope)
    }

    pub fn is_valid(&self) -> bool {
        match self {
            Self::Local(scope) => scope.target.engine == crate::ID && scope.is_valid(),
            Self::Shared(scope) => is_worker_scope(&scope.target) && scope.is_valid(),
        }
    }

    pub fn is_place_of(&self, context: &NativeReadContext) -> bool {
        match self {
            Self::Local(scope) => scope.is_place_of(context),
            Self::Shared(scope) => scope.is_place_of(context),
        }
    }

    pub fn check_answer(&self, context: &NativeReadContext, start: Option<&HiddenStart>) -> Result<()> {
        match self {
            Self::Local(scope) => scope.check_answer(context, start),
            Self::Shared(scope) => scope.check_answer(context, start),
        }
    }
}

pub type NativeWorkerRequest = MssqlWorkerRequest<crate::activity::MssqlActivityPoint>;
pub type NativeWorkerStarvationPoint = MssqlWorkerStarvationPoint<crate::activity::MssqlActivityPoint>;

impl<N: culprit_protocol::activity::NativeSessionDetails, L: culprit_protocol::activity::ActivityLock>
    WorkerRequestObservation for culprit_protocol::activity::RequestPoint<N, L>
{
    type BlockingOwner = culprit_protocol::ActivityWaitOwner;

    fn is_worker_queue_wait(&self) -> bool {
        use culprit_protocol::activity::ActivityWaitClass;
        self.wait.as_ref().is_some_and(|wait| wait.class == Some(ActivityWaitClass::WorkerQueue))
    }

    fn lock_owners(&self) -> &[Self::BlockingOwner] {
        if self.waiting_on_lock == Some(true) {
            self.wait.as_ref().map_or(&[], |wait| wait.owners.as_slice())
        } else {
            &[]
        }
    }
}

pub trait WorkerRequestObservation: RequestObservation + ActivityFrameEntry + Sized {
    type BlockingOwner: WorkerBlockingOwner;

    fn is_worker_queue_wait(&self) -> bool;
    fn lock_owners(&self) -> &[Self::BlockingOwner];
}

pub trait WorkerBlockingOwner: Clone {
    fn is_valid(&self) -> bool;
    fn session(&self) -> Option<NativeActivityIdentity>;
}

impl WorkerBlockingOwner for culprit_protocol::ActivityWaitOwner {
    fn is_valid(&self) -> bool {
        self.is_valid()
    }

    fn session(&self) -> Option<NativeActivityIdentity> {
        self.session()
    }
}

pub const MAX_WORKER_TASKS: usize = 128;
pub const MAX_WORKER_WAITERS: usize = 128;
pub const MAX_WORKER_REQUESTS: usize = MAX_WORKER_TASKS + MAX_WORKER_WAITERS;
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlWorkerBinding {
    pub address: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub task_address: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub created_ms_ticks: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub task_bound_ms_ticks: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub state: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub is_preemptive: Option<bool>,
}
impl MssqlWorkerBinding {
    pub fn is_valid(&self) -> bool {
        is_nonzero_address(&self.address)
            && self.task_address.as_deref().is_none_or(is_address)
            && self.created_ms_ticks.as_deref().is_none_or(is_bigint)
            && self.task_bound_ms_ticks.as_deref().is_none_or(is_bigint)
            && self.state.as_deref().is_none_or(|state| !state.is_empty() && state.len() <= 60)
    }
    pub fn is_assigned_to(&self, task: &MssqlWorkerTask) -> bool {
        self.is_valid()
            && self.task_address.as_deref() == Some(task.address.as_str())
            && self.created_ms_ticks.is_some()
            && self.task_bound_ms_ticks.is_some()
            && self.state.as_deref().is_some_and(|state| matches!(state, "RUNNING" | "RUNNABLE" | "SUSPENDED"))
            && matches!(task.state.as_str(), "RUNNING" | "RUNNABLE" | "SUSPENDED" | "SPINLOOP")
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlWorkerWait {
    pub task_address: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub session_id: Option<i16>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub execution_context_id: Option<u32>,
    pub native_type: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub elapsed_ms: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub request_id: Option<u32>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub scheduler_id: Option<u32>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub parent_node_id: Option<u32>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub request: Option<ActivityKey>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub blocking_task_address: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub blocking_session_id: Option<i16>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub blocking_execution_context_id: Option<i32>,
}
impl MssqlWorkerWait {
    pub fn is_valid(&self) -> bool {
        is_nonzero_address(&self.task_address)
            && !self.native_type.is_empty()
            && self.native_type.len() <= 60
            && self.blocking_task_address.as_deref().is_none_or(is_address)
            && self.request.as_ref().is_none_or(|request| {
                request.is_valid()
                    && self.session_id.and_then(|id| u32::try_from(id).ok()).map(|id| id.to_string()).as_deref()
                        == Some(request.session.id.as_str())
                    && self.request_id.map(|id| id.to_string()).as_deref()
                        == request.request.as_ref().map(|request| request.id.as_str())
            })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlWorkerTask {
    pub address: String,
    pub state: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub scheduler_id: Option<u32>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub parent_node_id: Option<u32>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub scheduler_work_queue_count: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub session_id: Option<i16>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub request_id: Option<u32>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub execution_context_id: Option<u32>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub worker: Option<MssqlWorkerBinding>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub wait: Option<MssqlWorkerWait>,
    /// Joined native request key only. Missing generations/statement checks never acquire one by session ID.
    #[serde(deserialize_with = "Option::deserialize")]
    pub request: Option<ActivityKey>,
}
impl MssqlWorkerTask {
    pub fn is_valid(&self) -> bool {
        is_nonzero_address(&self.address)
            && !self.state.is_empty()
            && self.state.len() <= 60
            && self.worker.as_ref().is_none_or(MssqlWorkerBinding::is_valid)
            && self.wait.as_ref().is_none_or(|wait| {
                wait.is_valid()
                    && wait.task_address == self.address
                    && wait.session_id == self.session_id
                    && wait.execution_context_id == self.execution_context_id
                    && wait.request_id == self.request_id
                    && wait.request == self.request
                    && wait.scheduler_id == self.scheduler_id
                    && wait.parent_node_id == self.parent_node_id
            })
            && self.request.as_ref().is_none_or(|request| {
                request.is_valid()
                    && self.session_id.and_then(|id| u32::try_from(id).ok()).map(|id| id.to_string()).as_deref()
                        == Some(request.session.id.as_str())
                    && request.request.as_ref().map(|request| request.id.as_str())
                        == self.request_id.map(|id| id.to_string()).as_deref()
            })
    }
    pub fn worker_binding_unavailable(&self) -> bool {
        self.worker.as_ref().is_some_and(|worker| !worker.is_assigned_to(self))
            || self.worker.is_none() && !matches!(self.state.as_str(), "PENDING" | "DONE")
    }
    pub fn assigned_worker(&self) -> Option<&MssqlWorkerBinding> {
        self.worker.as_ref().filter(|worker| worker.is_assigned_to(self))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlWorkerRequest<Request> {
    pub observation: Request,
    #[serde(deserialize_with = "Option::deserialize")]
    pub before_check: Option<TaskRequestCheck>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub after_check: Option<TaskRequestCheck>,
}
impl<Request: WorkerRequestObservation> MssqlWorkerRequest<Request> {
    pub fn context(&self) -> TaskRequestContext {
        TaskRequestContext::from_checks(true, &self.before_check, &self.after_check)
    }
    fn checks_are_valid(&self, point: &MssqlWorkerStarvationPoint<Request>) -> bool {
        [&self.before_check, &self.after_check].into_iter().flatten().all(|check| {
            ObservationBounds::new(&point.observed_at, &point.context.observed_until)
                .is_some_and(|bounds| bounds.contains(&check.observed_at))
        }) && match (&self.before_check, &self.after_check) {
            (Some(before), Some(after)) => ObservationBounds::new(&before.observed_at, &after.observed_at).is_some(),
            _ => true,
        }
    }
    pub fn is_qualified(&self) -> bool {
        self.context() == TaskRequestContext::CheckedAtBounds
            && self.observation.has_established_session()
            && self.observation.key().request.is_some()
            && self.observation.work() != RequestWork::Unnamed
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlWorkerStarvationPoint<Request> {
    /// Actual native acquisition owner. Its database route, when present, does not own this task population.
    pub context: NativeReadContext,
    /// Exact source-observed shared instance/node; all task/worker counts retain shared scope.
    pub worker_scope: SharedResourceIdentity,
    pub observed_at: String,
    pub tasks: Vec<MssqlWorkerTask>,
    /// A separate bounded THREADPOOL census includes waits with no session/task/request association.
    pub threadpool_waits: Vec<MssqlWorkerWait>,
    pub requests: Vec<MssqlWorkerRequest<Request>>,
    pub tasks_limited: bool,
    pub waits_limited: bool,
    /// SQL Server answered a login without the documented right, so workers of other databases may be missing.
    pub partly_visible: bool,
}
impl<Request> MssqlWorkerStarvationPoint<Request> {
    pub fn map_requests<Bound>(self, mut bind: impl FnMut(Request) -> Bound) -> MssqlWorkerStarvationPoint<Bound> {
        MssqlWorkerStarvationPoint {
            context: self.context,
            worker_scope: self.worker_scope,
            observed_at: self.observed_at,
            tasks: self.tasks,
            threadpool_waits: self.threadpool_waits,
            requests: self
                .requests
                .into_iter()
                .map(|request| MssqlWorkerRequest {
                    observation: bind(request.observation),
                    before_check: request.before_check,
                    after_check: request.after_check,
                })
                .collect(),
            tasks_limited: self.tasks_limited,
            waits_limited: self.waits_limited,
            partly_visible: self.partly_visible,
        }
    }
}

/// The answer to a question about workers, with the numbers that it lacks.
pub struct WorkerStarvationRead {
    pub point: NativeWorkerStarvationPoint,
    pub hidden: crate::local_source::HiddenServer,
    pub unread_counts: Vec<culprit_model::coverage::UnreadCount>,
    pub unfit_rows: Vec<culprit_model::coverage::UnfitRows>,
}

impl WorkerStarvationRead {
    pub fn coverage(&self) -> culprit_model::StateSourceCoverage {
        let coverage = self.point.coverage().with_unread_counts(self.unread_counts.clone());
        self.hidden.mark(coverage.with_unfit_rows(self.unfit_rows.clone()))
    }
}

impl<Request: WorkerRequestObservation> MssqlWorkerStarvationPoint<Request> {
    pub fn coverage(&self) -> culprit_model::StateSourceCoverage {
        let is_cut = self.tasks_limited || self.waits_limited;
        let part = if is_cut {
            Some(SourcePart::FirstRows { of: None })
        } else {
            (!self.is_complete_scope() && !self.partly_visible).then_some(SourcePart::Because(WhyPartial::RequestsGone))
        };
        let hidden = self.partly_visible.then(|| SourceFailure::missing(crate::rights::SERVER_STATE.named));
        culprit_model::StateSourceCoverage::collected(crate::source_read::WORKER_QUEUE_SOURCE.into(), 1)
            .with_part(part)
            .with_failure(hidden)
    }

    pub fn is_complete_scope(&self) -> bool {
        !self.tasks_limited
            && !self.waits_limited
            && !self.partly_visible
            && self.requests.iter().all(MssqlWorkerRequest::is_qualified)
            && self.tasks.iter().all(|task| !task.worker_binding_unavailable())
    }

    pub fn is_valid(&self) -> bool {
        let mut tasks = BTreeSet::new();
        let mut waits = BTreeSet::new();
        let mut workers = BTreeSet::new();
        let mut requests = BTreeSet::new();
        self.context.has_local_owner()
            && self.worker_scope.is_valid()
            && self.worker_scope.engine == crate::ID
            && self.context.partition.member() == Some(&self.worker_scope)
            && match &self.context.target {
                // The workers of a pool belong to the pool, whichever database the question was asked in.
                CollectionTarget::Database(_) => {
                    matches!(self.worker_scope.kind, SharedResourceKind::Instance | SharedResourceKind::Node)
                        && self.context.database_writable.is_some()
                }
                CollectionTarget::ConfiguredConnection(_) => false,
                CollectionTarget::Shared(owner) => {
                    owner == &self.worker_scope && is_worker_scope(owner) && self.context.database_writable.is_none()
                }
            }
            && ObservationBounds::new(&self.context.observed_from, &self.context.observed_until)
                .is_some_and(|bounds| bounds.contains(&self.observed_at))
            && self.tasks.len() <= MAX_WORKER_TASKS
            && self.threadpool_waits.len() <= MAX_WORKER_WAITERS
            && self.requests.len() <= MAX_WORKER_REQUESTS
            && self.tasks.iter().all(|task| {
                task.is_valid()
                    && tasks.insert(&task.address)
                    && task.assigned_worker().is_none_or(|worker| workers.insert(&worker.address))
            })
            && self
                .threadpool_waits
                .iter()
                .all(|wait| wait.is_valid() && wait.native_type == "THREADPOOL" && waits.insert(&wait.task_address))
            && self.requests.iter().all(|request| {
                request.observation.is_valid()
                    && request.checks_are_valid(self)
                    && request.observation.key().request.is_some()
                    && requests.insert(request.observation.key())
            })
            && ActivityIndex::validate(self.requests.iter().map(|row| &row.observation)).is_ok()
            && self
                .tasks
                .iter()
                .filter_map(|task| task.request.as_ref())
                .chain(self.threadpool_waits.iter().filter_map(|wait| wait.request.as_ref()))
                .all(|request| requests.contains(request))
    }
    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        worker_point_key(&self.context, &self.observed_at)
    }
}

/// Native SQL Server lock-wait grammar shared by Activity and task diagnosis.
pub fn mssql_lock_wait_type(wait_type: &str) -> bool {
    wait_type.get(..4).is_some_and(|prefix| prefix.eq_ignore_ascii_case("LCK_"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{activity::MssqlActivityPoint, request_work::task_space::TaskRequestState};
    use culprit_model::{
        ActivityScopeBasis, DatabaseIdentity, NativeIdentity,
        plan::{DefinitionPayload, PayloadUnavailable},
    };
    use culprit_protocol::{
        SourcePartition,
        activity::{ActivityBlockingStatus, ActivityCounters, ActivityPoint},
    };

    fn qualified_request() -> NativeWorkerRequest {
        let check =
            TaskRequestCheck { observed_at: "2026-01-01T00:00:01Z".into(), state: TaskRequestState::SameStatement };
        MssqlWorkerRequest {
            observation: ActivityPoint {
                blocking_status: ActivityBlockingStatus::Known,
                last_request_age_ms: None,
                transaction_age_ms: None,
                open_transactions: None,
                session_counters: ActivityCounters::default(),
                request_counters: Some(ActivityCounters::default()),
                session_context: None,
                key: ActivityKey {
                    session: NativeActivityIdentity {
                        id: "42".into(),
                        generation: "2026-01-01T00:00:00.0000000".into(),
                    },
                    request: Some(NativeActivityIdentity { id: "0".into(), generation: "2026-01-01T00:00:01Z".into() }),
                    transaction: None,
                },
                idle: false,
                scope: ActivityScopeBasis::RequestDatabase,
                state: "running".into(),
                database: Some("shop".into()),
                command: Some("SELECT".into()),
                elapsed_ms: Some(Counter::new(100)),
                waiting_on_lock: Some(false),
                wait: None,
                query_hash: None,
                statement_identity: Some(NativeIdentity::new("stmt-1")),
                code: None,
                client: None,
                statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
                previous: None,
                statement_maintenance: None,
            },
            before_check: Some(check.clone()),
            after_check: Some(check),
        }
    }

    fn bound_task(state: &str, worker: Option<MssqlWorkerBinding>) -> MssqlWorkerTask {
        MssqlWorkerTask {
            address: "0000000000000001".into(),
            state: state.into(),
            scheduler_id: Some(0),
            parent_node_id: Some(0),
            scheduler_work_queue_count: Some(Counter::new(1)),
            session_id: Some(42),
            request_id: Some(0),
            execution_context_id: Some(0),
            worker,
            wait: None,
            request: None,
        }
    }

    fn valid_worker(task_address: &str) -> MssqlWorkerBinding {
        MssqlWorkerBinding {
            address: "0000000000000002".into(),
            task_address: Some(task_address.into()),
            created_ms_ticks: Some("10".into()),
            task_bound_ms_ticks: Some("11".into()),
            state: Some("RUNNING".into()),
            is_preemptive: Some(false),
        }
    }

    fn base_point() -> MssqlWorkerStarvationPoint<MssqlActivityPoint> {
        let scope = SharedResourceIdentity {
            engine: crate::ID,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("ns"),
            native: NativeIdentity::new("inst"),
        };
        MssqlWorkerStarvationPoint {
            context: NativeReadContext {
                target: DatabaseIdentity::server(crate::ID, "shop", "sql.internal", 1433, None).into(),
                partition: SourcePartition::InstanceLocal { member: Some(scope.clone()), epoch: Some("a".repeat(64)) },
                database_writable: Some(true),
                observed_from: "2026-01-01T00:00:00Z".into(),
                observed_until: "2026-01-01T00:00:02Z".into(),
            },
            worker_scope: scope,
            observed_at: "2026-01-01T00:00:01Z".into(),
            tasks: vec![bound_task("RUNNING", Some(valid_worker("0000000000000001"))), bound_task("PENDING", None)],
            threadpool_waits: Vec::new(),
            requests: vec![qualified_request()],
            tasks_limited: false,
            waits_limited: false,
            partly_visible: false,
        }
    }

    #[test]
    fn threadpool_waits_respect_negative_generation_evidence_from_the_same_session_only() {
        for peer_id in ["43", "42"] {
            let mut point = base_point();
            let request = point.requests[0].observation.key.clone();
            point.tasks.truncate(1);
            point.tasks[0].request = Some(request.clone());
            point.tasks[0].execution_context_id = Some(1);
            point.threadpool_waits.push(MssqlWorkerWait {
                task_address: "0000000000000003".into(),
                session_id: Some(42),
                execution_context_id: Some(0),
                native_type: "THREADPOOL".into(),
                elapsed_ms: Some(Counter::new(100)),
                request_id: Some(0),
                scheduler_id: Some(0),
                parent_node_id: Some(0),
                request: Some(request.clone()),
                blocking_task_address: None,
                blocking_session_id: None,
                blocking_execution_context_id: None,
            });
            let mut peer = qualified_request();
            peer.observation.key.session.id = peer_id.into();
            peer.observation.key.request.as_mut().unwrap().id = "1".into();
            peer.observation.session_context = Some(Box::new(culprit_protocol::activity::ActivitySessionContext {
                lifecycle: culprit_model::identity::SessionLifecycle::Connecting,
                login_age_ms: None,
                last_request_end_age_ms: None,
                client_library: None,
                client_process_id: None,
                native: None,
            }));
            point.requests.push(peer);
            let evidence = WorkerStarvationEvidence::from_point(&point).unwrap();
            assert_eq!(evidence.observed_threadpool_waits, 1);
            assert_eq!(evidence.assigned_workers, 1);
            if peer_id == "42" {
                assert!(evidence.contributions.is_empty());
                assert!(evidence.affected_requests.is_empty());
                assert_eq!(evidence.unassigned_threadpool_waits, 1);
                assert_eq!(evidence.unqualified_requests, 2);
            } else {
                assert_eq!(evidence.contributions.len(), 1);
                assert_eq!(evidence.affected_requests, [request]);
                assert_eq!(evidence.unassigned_threadpool_waits, 0);
                assert_eq!(evidence.unqualified_requests, 1);
            }
        }
    }

    #[test]
    fn invalid_native_worker_population_is_refused_before_projecting_request_authority() {
        let mut point = base_point();
        point.tasks.truncate(1);
        assert!(point.is_valid());
        let projected = std::cell::Cell::new(false);
        let authority = |_: &MssqlActivityPoint| {
            projected.set(true);
            true
        };
        point.tasks.push(point.tasks[0].clone());
        assert!(WorkerStarvationEvidence::with_session_authority(&point, authority).is_err());
        assert!(!projected.get());
    }

    /// Each list has a limit of its own. A reader who isn't told takes the first tasks for all of them.
    #[test]
    fn a_list_of_tasks_or_waits_that_was_cut_says_so() {
        let said = |tasks_limited, waits_limited, change: fn(&mut MssqlWorkerStarvationPoint<MssqlActivityPoint>)| {
            let mut point = MssqlWorkerStarvationPoint { tasks_limited, waits_limited, ..base_point() };
            change(&mut point);
            let source = point.coverage();
            (source.stopped, source.why_partial)
        };
        for (tasks_limited, waits_limited) in [(true, false), (false, true), (true, true)] {
            let cut = (Some(CollectionStop::RowLimit), None);
            assert_eq!(said(tasks_limited, waits_limited, |_| ()), cut, "{tasks_limited} {waits_limited}");
        }
        assert_eq!(said(false, false, |_| ()), (None, None));
        let gone = (None, Some(WhyPartial::RequestsGone));
        assert_eq!(said(false, false, |point| point.requests[0].before_check = None), gone);
    }

    #[test]
    fn worker_starvation_complete_scope_checks_limits_requests_and_task_worker_bindings() {
        assert!(base_point().is_complete_scope());

        let mut tasks_limited = base_point();
        tasks_limited.tasks_limited = true;
        assert!(!tasks_limited.is_complete_scope());

        let mut waits_limited = base_point();
        waits_limited.waits_limited = true;
        assert!(!waits_limited.is_complete_scope());

        let mut partly_visible = base_point();
        partly_visible.partly_visible = true;
        assert!(!partly_visible.is_complete_scope());

        let mut unqualified_request = base_point();
        unqualified_request.requests[0].before_check = None;
        assert!(!unqualified_request.is_complete_scope());

        let mut missing_worker = base_point();
        missing_worker.tasks[0].worker = None;
        assert!(!missing_worker.is_complete_scope());

        let mut mismatched_worker = base_point();
        mismatched_worker.tasks[0].worker = Some(valid_worker("00000000000000FF"));
        assert!(!mismatched_worker.is_complete_scope());
    }
}
