//! Capture-local task allocation/deallocation observations. Native request counters may include reservations,
//! cached objects and earlier statements in the same batch. They are not footprint, spill time or allocator proof.
use super::participant::{Place, RequestCapture, RequestObservation};
use crate::operations::task_incidents::{RetainedTaskAllocation, TaskRequest};
use crate::{
    dataset::IncidentFamily,
    recorded_troubles::{RecordedCase, RecordedKind, RecordedWords},
    row::valid_counter,
};
use culprit_check_kit::incident_limit::{Extent, IncidentLimit};
use culprit_model::{
    ActivityKey, ActivityScopeBasis, Counter, NativeIdentity, Result,
    dialect::GrammarProfile,
    ids::valid_evidence_key as valid_key,
    plan::digest,
    time::{ObservationBounds, canonical_time},
};
use culprit_protocol::{
    CollectionStop,
    diagnostic_revision::{AfterRestart, IncidentRecovery, TroubleOf},
    recipes::{Asks, First, Opener},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

pub mod report;

pub const MAX_TASK_SPACE_OBSERVATIONS: usize = 4096;

pub use culprit_mssql_portable::reports::task_space::TaskSpaceIdentity;

pub trait TaskSpaceKey: Sized {
    fn is_valid(&self) -> bool;
}

impl TaskSpaceKey for TaskSpaceIdentity {
    fn is_valid(&self) -> bool {
        canonical_id(&self.session_id)
            && self.session_id != "0"
            && canonical_id(&self.request_id)
            && canonical_id(&self.execution_context_id)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum TaskRequestState {
    SameStatement,
    Missing,
    Changed,
    Unverified,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct TaskRequestCheck {
    pub observed_at: String,
    pub state: TaskRequestState,
}

impl TaskRequestCheck {
    pub fn is_valid(&self) -> bool {
        canonical_time(&self.observed_at).is_ok()
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum TaskRequestContext {
    NativeJoinOnly,
    CheckedAtBounds,
    Changed,
    Missing,
    Unverified,
}

impl TaskRequestContext {
    /// One endpoint-state rule for native request details. Missing native rows remain Missing, never recovery.
    pub fn from_checks(has_request: bool, before: &Option<TaskRequestCheck>, after: &Option<TaskRequestCheck>) -> Self {
        let states = [before, after];
        if states.into_iter().flatten().any(|check| check.state == TaskRequestState::Changed) {
            return TaskRequestContext::Changed;
        }
        if states.into_iter().flatten().any(|check| check.state == TaskRequestState::Missing) {
            return TaskRequestContext::Missing;
        }
        if !has_request {
            return TaskRequestContext::Unverified;
        }
        if states.iter().all(|check| check.is_none()) {
            return TaskRequestContext::NativeJoinOnly;
        }
        if states
            .into_iter()
            .all(|check| check.as_ref().is_some_and(|check| check.state == TaskRequestState::SameStatement))
        {
            TaskRequestContext::CheckedAtBounds
        } else {
            TaskRequestContext::Unverified
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct TaskSpaceObservation<Request> {
    pub source: String,
    pub observed_at: String,
    /// Only a tuple within this capture. It has no task-generation evidence and cannot authorize a later delta.
    pub task: TaskSpaceIdentity,
    /// Native temporary database identifier, not ownership of the selected application database or Azure pool.
    pub native_database_id: String,
    pub bytes_per_page: u32,
    pub user_allocated_pages: Option<Counter>,
    pub user_deallocated_pages: Option<Counter>,
    pub internal_allocated_pages: Option<Counter>,
    pub internal_deallocated_pages: Option<Counter>,
    /// Native joined request context remains useful even when later checks cannot establish continuity.
    pub request: Option<Request>,
    pub before_check: Option<TaskRequestCheck>,
    pub after_check: Option<TaskRequestCheck>,
    pub statement_identity: Option<NativeIdentity>,
    pub plan_identity: Option<NativeIdentity>,
}

/// A request holds much of the space for temporary data. It can't say which of its statements took it.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct HeldTemporarySpace {
    pub request: ActivityKey,
    pub statement_identity: NativeIdentity,
}

impl RecordedCase for HeldTemporarySpace {
    /// The bytes that a task still holds, if the server measured them.
    type Seen = Option<u64>;
    const KIND: RecordedKind<Self> = RecordedKind {
        of: TroubleOf::Server,
        opened_by: &[Opener::Read(
            "mssql.task-space",
            First::Picked("su.internal_objects_alloc_page_count-su.internal_objects_dealloc_page_count>=@P2"),
        )],
        asks: Asks::Reads(&["mssql.statement-definitions"]),
        limit: IncidentLimit::TEMPORARY_SPACE,
        responsible: crate::who::TEMPORARY_SPACE,
        names: &[],
        // The request's pages in tempdb end with the process.
        over: IncidentRecovery::Listed(AfterRestart::Over),
        shown_by: |held| held.map(|bytes| Extent::of_bytes(Some(bytes))),
        words: RecordedWords::ItsReport { title: |_| culprit_model::message!("view.task_space.incident") },
    };
    const FAMILY: Option<IncidentFamily> = Some(IncidentFamily::TaskSpace);

    fn is_valid(&self) -> bool {
        self.request.is_valid() && self.request.request.is_some() && self.statement_identity.is_valid()
    }

    fn happens_to(&self) -> Option<Vec<&str>> {
        None
    }
}

impl HeldTemporarySpace {
    pub(crate) fn extent(held: Option<u64>) -> Extent {
        (Self::KIND.shown_by)(&held).unwrap_or_default()
    }
}

pub type NativeTaskSpace = TaskSpaceObservation<crate::activity::MssqlActivityPoint>;
pub type NativeTaskSpaceSnapshot = TaskSpaceSnapshot<crate::activity::MssqlActivityPoint>;

/// The local execution identity and coverage observed during one bounded task inventory.
pub struct TaskSpaceRead {
    pub context: culprit_protocol::NativeReadContext,
    pub snapshot: NativeTaskSpaceSnapshot,
    pub hidden: crate::local_source::HiddenServer,
    pub unread_counts: Vec<culprit_model::coverage::UnreadCount>,
    pub unfit_rows: Vec<culprit_model::coverage::UnfitRows>,
    /// What the list lacks although no part of the read failed.
    pub part: Option<culprit_model::coverage::SourcePart>,
    pub failure: Option<culprit_model::SourceFailure>,
}

impl TaskSpaceRead {
    pub fn coverage(&self) -> Result<culprit_model::StateSourceCoverage> {
        let source = crate::read_sources::activity::TASK_SPACE.id;
        let snapshot = &self.snapshot;
        if snapshot.source != source
            || !snapshot.is_valid()
            || snapshot.observed_from != self.context.observed_from
            || snapshot.observed_until != self.context.observed_until
        {
            return Err(crate::row::invalid_data());
        }
        let count = u32::try_from(snapshot.observations.len()).map_err(|_| crate::row::invalid_data())?;
        let coverage = culprit_model::StateSourceCoverage::collected(source.into(), count)
            .with_unread_counts(self.unread_counts.clone())
            .with_unfit_rows(self.unfit_rows.clone())
            .with_part(self.part.clone())
            .with_failure(self.failure.clone());
        Ok(self.hidden.mark(coverage))
    }
}

impl<Request> TaskSpaceObservation<Request> {
    pub fn map_request<Bound>(self, bind: impl FnOnce(Request) -> Bound) -> TaskSpaceObservation<Bound> {
        TaskSpaceObservation {
            source: self.source,
            observed_at: self.observed_at,
            task: self.task,
            native_database_id: self.native_database_id,
            bytes_per_page: self.bytes_per_page,
            user_allocated_pages: self.user_allocated_pages,
            user_deallocated_pages: self.user_deallocated_pages,
            internal_allocated_pages: self.internal_allocated_pages,
            internal_deallocated_pages: self.internal_deallocated_pages,
            request: self.request.map(bind),
            before_check: self.before_check,
            after_check: self.after_check,
            statement_identity: self.statement_identity,
            plan_identity: self.plan_identity,
        }
    }
}

impl<Request: RequestObservation> TaskSpaceObservation<Request> {
    pub fn key(&self) -> Result<String> {
        serde_json::to_vec(&self.task)
            .map(|value| digest(&value))
            .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }

    /// Checked endpoints qualify the request/statement context only. They do not supply a task incarnation or
    /// establish which statement in a multi-statement request produced the allocation counters.
    pub fn request_context(&self) -> TaskRequestContext {
        TaskRequestContext::from_checks(self.request.is_some(), &self.before_check, &self.after_check)
    }

    fn allocation(&self) -> RetainedTaskAllocation<'_> {
        RetainedTaskAllocation {
            user_allocated: self.user_allocated_pages,
            user_released: self.user_deallocated_pages,
            internal_allocated: self.internal_allocated_pages,
            internal_released: self.internal_deallocated_pages,
            checked_at_both_bounds: self.request_context() == TaskRequestContext::CheckedAtBounds,
            statement: self.statement_identity.as_ref(),
        }
    }

    /// The temporary space that this task still holds.
    pub fn retained_bytes(&self) -> Option<u64> {
        self.allocation().remaining_pages()?.checked_mul(u64::from(self.bytes_per_page))
    }

    /// The same bytes: those of temporary tables and table variables, and those that the server needs for its own work.
    pub(crate) fn retained_objects(&self) -> Option<(u64, u64)> {
        let (user, internal) = self.allocation().remaining_objects()?;
        let bytes = |pages: u64| pages.checked_mul(u64::from(self.bytes_per_page));
        bytes(user).zip(bytes(internal))
    }

    /// Attribute positive retained pages only to an independently checked request with generation authority.
    pub fn retaining_task_request<'a, Session, Lock>(
        &'a self,
        owner: &culprit_model::EngineId,
    ) -> Option<(&'a culprit_model::ActivityKey, &'a NativeIdentity)>
    where
        Session: culprit_protocol::activity::NativeSessionDetails,
        Request: std::borrow::Borrow<culprit_protocol::activity::RequestPoint<Session, Lock>>,
        culprit_protocol::activity::RequestPoint<Session, Lock>: 'a,
    {
        let request = self.request.as_ref()?.borrow();
        self.allocation().retaining_request(
            owner,
            TaskRequest {
                key: &request.key,
                statement: request.statement_identity.as_ref(),
                session_generation_known: request
                    .has_session_generation_authority_for_profile(&culprit_mssql_portable::PROFILE),
            },
        )
    }

    /// The counter and its optional request checks share the same acquisition interval.
    pub fn fits_context(&self, context: &culprit_protocol::NativeReadContext) -> bool {
        RequestCapture::new(context).is_some_and(|capture| self.matches_capture(&capture))
    }

    fn matches_capture(&self, capture: &RequestCapture<'_>) -> bool {
        self.within_bounds(&capture.bounds)
            && matches!(capture.place, Place::Database(database) if self.fits_database_capture(database))
    }

    pub fn within_bounds(&self, bounds: &ObservationBounds) -> bool {
        bounds.contains(&self.observed_at)
            && [&self.before_check, &self.after_check]
                .into_iter()
                .flatten()
                .all(|check| bounds.contains(&check.observed_at))
    }

    pub fn fits_database_capture(&self, database: &str) -> bool {
        self.request.as_ref().is_none_or(|request| request.fits_database(database))
    }

    pub fn is_valid(&self) -> bool {
        let checked = self.request_context() == TaskRequestContext::CheckedAtBounds;
        valid_key(&self.source)
            && canonical_time(&self.observed_at).is_ok()
            && self.task.is_valid()
            && canonical_id(&self.native_database_id)
            && self.native_database_id != "0"
            && self.bytes_per_page.is_power_of_two()
            && (512..=1_048_576).contains(&self.bytes_per_page)
            && [&self.before_check, &self.after_check].into_iter().flatten().all(TaskRequestCheck::is_valid)
            && (self.request.is_some()
                || [&self.before_check, &self.after_check]
                    .into_iter()
                    .flatten()
                    .all(|check| check.state != TaskRequestState::SameStatement))
            && match (&self.before_check, &self.after_check) {
                (Some(before), Some(after)) => {
                    ObservationBounds::new(&before.observed_at, &after.observed_at).is_some()
                }
                _ => true,
            }
            && self.request.as_ref().is_none_or(|request| {
                request.is_valid()
                    && request.key().session.id == self.task.session_id
                    && request.key().request.as_ref().is_some_and(|key| key.id == self.task.request_id)
                    && request.scope() == ActivityScopeBasis::RequestDatabase
                    && (checked || !request.has_statement())
            })
            && self.statement_identity.as_ref().is_none_or(|identity| {
                checked && identity.is_valid() && self.request.as_ref().is_some_and(|request| request.has_statement())
            })
            && self
                .plan_identity
                .as_ref()
                .is_none_or(|identity| identity.is_valid() && self.statement_identity.is_some())
    }

    pub fn redact_for_grammar(&mut self, grammar: &GrammarProfile) {
        if let Some(request) = &mut self.request {
            request.redact_for_grammar(grammar);
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct TaskSpaceSnapshot<Request> {
    pub source: String,
    pub observed_from: String,
    pub observed_until: String,
    pub observations: Vec<TaskSpaceObservation<Request>>,
}

impl<Request: RequestObservation> TaskSpaceSnapshot<Request> {
    /// Check the original request's database claim before publication can collapse detached labels.
    pub fn is_valid_for_database(&self, database: &str) -> bool {
        self.is_valid() && self.observations.iter().all(|row| row.fits_database_capture(database))
    }

    pub fn is_valid(&self) -> bool {
        let Some(bounds) = ObservationBounds::new(&self.observed_from, &self.observed_until) else { return false };
        let mut keys = BTreeSet::new();
        valid_key(&self.source)
            && self.observations.len() <= MAX_TASK_SPACE_OBSERVATIONS
            && self.observations.iter().all(|row| {
                row.is_valid()
                    && row.source == self.source
                    && row.within_bounds(&bounds)
                    && row.key().is_ok_and(|key| keys.insert(key))
            })
    }
}

fn canonical_id(value: &str) -> bool {
    valid_counter(value) && (value == "0" || !value.starts_with('0'))
}
