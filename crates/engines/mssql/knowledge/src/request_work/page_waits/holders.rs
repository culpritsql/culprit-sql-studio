//! A native blocking-task pointer is a point relationship. Resolving it to a guarded request neither proves
//! continuous latch ownership nor measures a statement's contribution to contention.
use super::writers::PageWriterTargetState;
use super::*;
use crate::row::is_nonzero_address;
use culprit_model::{MeasurementScope, valid_digest};

pub struct HolderLookup {
    pub origin: culprit_protocol::request_work::NativeRequestOrigin,
    /// `None` if the server hid it from the poll.
    pub epoch: Option<String>,
    pub query_hash: Option<String>,
    pub participant_wait_type: Option<String>,
    pub key: String,
    pub address: PageWaitAddress,
    pub task: MssqlPageTaskWait,
    /// What the page belonged to. `None` for a question about a whole server, for a page of tempdb and before SQL Server 2019.
    pub target: Option<Box<MappedPageTarget>>,
    pub original_observed_until: String,
}

pub type NativeHolderObservation = PageTaskHolderObservation<crate::activity::MssqlActivityPoint>;
pub type HolderWireSize = fn(&NativeHolderObservation, usize) -> Result<usize>;

pub struct HolderRead {
    pub context: culprit_protocol::NativeReadContext,
    pub observation: NativeHolderObservation,
    pub unread_tasks: Option<UnreadTasks>,
    pub unread_counts: Vec<culprit_model::coverage::UnreadCount>,
    pub optional_sql_failure: Option<culprit_model::SourceFailure>,
}

impl HolderRead {
    pub fn coverage(&self) -> culprit_model::StateSourceCoverage {
        let mut fields = culprit_protocol::DefinitionFields::new("");
        self.observation.record_definitions(&mut fields);
        let hidden = || self.unread_tasks.and_then(UnreadTasks::failure);
        let asked = culprit_model::coverage::WhyPartial::OnlyAsked;
        let mut coverage = super::capture::page_coverage(1, asked, self.unread_tasks)
            .with_failure(self.optional_sql_failure.clone().or_else(hidden))
            .with_unread_counts(self.unread_counts.clone());
        coverage.stopped =
            Self::stopped(self.unread_tasks, fields.into_references().into_iter().map(|field| field.payload));
        coverage
    }

    /// Whether the server refused a part. A statement that is too large says so itself, and no row is missing then.
    pub fn stopped<'a>(
        unread_tasks: Option<UnreadTasks>,
        payloads: impl IntoIterator<Item = &'a culprit_model::plan::DefinitionPayload>,
    ) -> Option<CollectionStop> {
        use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
        let is_refused = |payload: &DefinitionPayload| {
            matches!(
                payload,
                DefinitionPayload::Unavailable {
                    reason: PayloadUnavailable::SourceUnavailable
                        | PayloadUnavailable::Restricted
                        | PayloadUnavailable::BeingChanged
                }
            )
        };
        let refused = || payloads.into_iter().any(is_refused).then_some(CollectionStop::SourceUnavailable);
        unread_tasks.map(UnreadTasks::stopped).or_else(refused)
    }
}

/// A selected native task address has at most one owner. Two returned rows mean ambiguity, never permission
/// to choose a representative. The source stops retaining owner candidates at this bound.
pub const MAX_PAGE_TASK_HOLDER_ROWS: u32 = 2;

/// A page-task holder capture observes one transient point, never complete scope, after the original wait bound.
pub fn validates_scope_header(
    records: u32,
    sources: &[culprit_model::StateSourceCoverage],
    database_writable: Option<bool>,
    participant_writable: Option<bool>,
    original_observed_until: &str,
    observed_from: &str,
) -> bool {
    records == 1
        && sources.len() == 1
        && !sources[0].complete_scope
        && database_writable == participant_writable
        && ObservationBounds::new(original_observed_until, observed_from).is_some()
}

pub use culprit_mssql_portable::reports::page_holders::{MssqlPageTaskIdentity, PageTaskHolderRelation};

pub trait PageTaskIdentity: Sized {
    fn is_valid(&self) -> bool;
    fn matches_activity_key(&self, key: &ActivityKey) -> bool;
    fn matches_reported_holder(&self, waiter: &MssqlPageTaskWait) -> bool;
    fn is_consistent_with_reported_holder(&self, waiter: &MssqlPageTaskWait) -> bool;
}

impl PageTaskIdentity for MssqlPageTaskIdentity {
    fn is_valid(&self) -> bool {
        is_nonzero_address(&self.task_address)
            && self.session_id.is_none_or(|id| id > 0 && id <= i16::MAX as u32)
            && self.request_id.is_none_or(|id| id <= i32::MAX as u32)
            && self.execution_context_id <= i32::MAX as u32
    }

    fn matches_activity_key(&self, key: &ActivityKey) -> bool {
        self.session_id == key.session.id.parse().ok()
            && self.request_id == key.request.as_ref().and_then(|key| key.id.parse().ok())
            && self.session_id.is_some()
            && self.request_id.is_some()
    }

    fn matches_reported_holder(&self, waiter: &MssqlPageTaskWait) -> bool {
        waiter.blocking_task_address.as_deref() == Some(self.task_address.as_str())
            && waiter.blocking_session_id.and_then(|id| u32::try_from(id).ok()) == self.session_id
            && self.session_id.is_some()
            && waiter.blocking_execution_context_id.and_then(|id| u32::try_from(id).ok())
                == Some(self.execution_context_id)
    }

    /// A missing native field leaves task-only context. Contradictory native fields do not qualify a holder.
    fn is_consistent_with_reported_holder(&self, waiter: &MssqlPageTaskWait) -> bool {
        waiter.blocking_task_address.as_deref() == Some(self.task_address.as_str())
            && !waiter.blocking_session_id.is_some_and(|id| id < 0)
            && waiter
                .blocking_session_id
                .filter(|id| *id > 0)
                .is_none_or(|id| self.session_id.is_none_or(|session| u32::try_from(id).ok() == Some(session)))
            && waiter
                .blocking_execution_context_id
                .filter(|id| *id >= 0)
                .is_none_or(|id| u32::try_from(id).ok() == Some(self.execution_context_id))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlPageTaskHolder<Request> {
    pub relation: PageTaskHolderRelation,
    pub matching_owner_rows: u32,
    /// Native task fields remain useful when the source cannot qualify a client request or its database.
    pub task: Option<MssqlPageTaskIdentity>,
    /// Same-point native request identity, with SQL attached only after exact generation/locator rechecks.
    pub request: Option<Box<Request>>,
}

impl<Request: RequestObservation> MssqlPageTaskHolder<Request> {
    pub fn is_valid(&self) -> bool {
        self.matching_owner_rows <= MAX_PAGE_TASK_HOLDER_ROWS
            && self.task.as_ref().is_none_or(MssqlPageTaskIdentity::is_valid)
            && self.request.as_ref().is_none_or(|row| {
                row.is_valid()
                    && row.key().request.is_some()
                    && works_there(row.scope())
                    && row.statement_identity().is_some()
                    && self.task.as_ref().is_some_and(|task| task.matches_activity_key(row.key()))
            })
            && match self.relation {
                PageTaskHolderRelation::QualifiedRequest => {
                    self.matching_owner_rows == 1 && self.task.is_some() && self.request.is_some()
                }
                PageTaskHolderRelation::TaskOnly | PageTaskHolderRelation::OtherDatabase => {
                    self.matching_owner_rows == 1 && self.task.is_some() && self.request.is_none()
                }
                PageTaskHolderRelation::Ambiguous => {
                    self.matching_owner_rows == MAX_PAGE_TASK_HOLDER_ROWS
                        && self.task.is_none()
                        && self.request.is_none()
                }
                PageTaskHolderRelation::Changed => self.matching_owner_rows <= 1 && self.request.is_none(),
                PageTaskHolderRelation::NotReported
                | PageTaskHolderRelation::Sentinel
                | PageTaskHolderRelation::SelfReference
                | PageTaskHolderRelation::Unavailable => {
                    self.matching_owner_rows == 0 && self.task.is_none() && self.request.is_none()
                }
            }
    }

    fn fits_task(&self, waiter: Option<&MssqlPageTaskWait>) -> bool {
        if !self.is_valid() {
            return false;
        }
        let Some(waiter) = waiter else { return self.relation == PageTaskHolderRelation::Unavailable };
        match self.relation {
            PageTaskHolderRelation::QualifiedRequest | PageTaskHolderRelation::OtherDatabase => self
                .task
                .as_ref()
                .is_some_and(|task| task.matches_reported_holder(waiter) && task.task_address != waiter.task_address),
            PageTaskHolderRelation::TaskOnly => self.task.as_ref().is_some_and(|task| {
                task.is_consistent_with_reported_holder(waiter) && task.task_address != waiter.task_address
            }),
            PageTaskHolderRelation::NotReported => {
                waiter.blocking_task_address.as_deref().is_none_or(|address| !is_nonzero_address(address))
            }
            PageTaskHolderRelation::Sentinel => waiter.blocking_session_id.is_some_and(|id| id < 0),
            PageTaskHolderRelation::SelfReference => {
                waiter.blocking_task_address.as_deref() == Some(waiter.task_address.as_str())
            }
            PageTaskHolderRelation::Changed
            | PageTaskHolderRelation::Ambiguous
            | PageTaskHolderRelation::Unavailable => true,
        }
    }

    fn redact_for_grammar(&mut self, grammar: &GrammarProfile) {
        if let Some(request) = &mut self.request {
            request.redact_for_grammar(grammar);
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlPageTaskHolderPoint<Request> {
    pub observed_at: String,
    pub database_writable: Option<bool>,
    pub request: PageWaitRequestState,
    pub wait: PageWaitRelation,
    pub holder: MssqlPageTaskHolder<Request>,
}

impl<Request: RequestObservation> MssqlPageTaskHolderPoint<Request> {
    fn fits_task(&self, task: Option<&MssqlPageTaskWait>) -> bool {
        canonical_time(&self.observed_at).is_ok()
            && task.is_none_or(|task| task.is_valid() && task.observed_at == self.observed_at)
            && self.holder.fits_task(task)
            && (self.request == PageWaitRequestState::SameStatement || self.wait == PageWaitRelation::Unqualified)
            && (self.holder.relation != PageTaskHolderRelation::QualifiedRequest
                || self.wait == PageWaitRelation::OriginalObserved)
    }

    fn original_wait_not_observed(&self) -> bool {
        matches!(self.request, PageWaitRequestState::Missing | PageWaitRequestState::Changed)
            || self.request == PageWaitRequestState::SameStatement
                && matches!(self.wait, PageWaitRelation::NoLongerObserved | PageWaitRelation::Different)
    }
}

pub type PageTaskHolderTargetCheck =
    culprit_mssql_portable::reports::page_waits::PageTaskHolderTargetCheck<culprit_protocol::NativeReadContext>;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct PageTaskHolderObservation<Request> {
    pub observed_from: String,
    pub observed_until: String,
    pub focus_key: String,
    pub target_state: PageWriterTargetState,
    /// One canonical new page/request/task observation. Its task is the first holder point's raw native row.
    pub page: Option<Box<PageWaitObservation<Request>>>,
    /// Independent final header/catalog point. It never overwrites the earlier page's checked mapping or clock.
    pub final_target: Option<Box<PageTaskHolderTargetCheck>>,
    pub before: MssqlPageTaskHolderPoint<Request>,
    /// The final task row is a distinct native observation, not a rewritten first point.
    pub after_task: Option<MssqlPageTaskWait>,
    pub after: MssqlPageTaskHolderPoint<Request>,
}

impl<Request> PageTaskHolderObservation<Request> {
    pub fn map_requests<Bound>(self, mut bind: impl FnMut(Request) -> Bound) -> PageTaskHolderObservation<Bound> {
        let page = self.page.map(|page| Box::new(page.map_request(&mut bind)));
        let mut bind_point = |point: MssqlPageTaskHolderPoint<Request>| MssqlPageTaskHolderPoint {
            observed_at: point.observed_at,
            database_writable: point.database_writable,
            request: point.request,
            wait: point.wait,
            holder: MssqlPageTaskHolder {
                relation: point.holder.relation,
                matching_owner_rows: point.holder.matching_owner_rows,
                task: point.holder.task,
                request: point.holder.request.map(|row| Box::new(bind(*row))),
            },
        };
        PageTaskHolderObservation {
            observed_from: self.observed_from,
            observed_until: self.observed_until,
            focus_key: self.focus_key,
            target_state: self.target_state,
            page,
            final_target: self.final_target,
            before: bind_point(self.before),
            after_task: self.after_task,
            after: bind_point(self.after),
        }
    }
}

impl<Request: culprit_protocol::StatementPayload> PageTaskHolderObservation<Request> {
    /// The statements of the one who waits and of the ones who hold the page.
    pub fn record_definitions<'a>(&'a self, fields: &mut culprit_protocol::DefinitionFields<'a, '_>) {
        if let Some(page) = &self.page {
            fields.add_request("page/request", &page.request);
        }
        for (bound, point) in [("before", &self.before), ("after", &self.after)] {
            if let Some(request) = &point.holder.request {
                fields.add_request(format_args!("{bound}/holder/request"), &**request);
            }
        }
    }
}

impl<Request: PageWaitRequest> PageTaskHolderObservation<Request> {
    pub fn is_valid(&self) -> bool {
        let Some(bounds) = ObservationBounds::new(&self.observed_from, &self.observed_until) else { return false };
        let before_task = self.page.as_ref().and_then(|page| page.task_wait.as_ref());
        let of_a_server = self.measured_in() == MeasurementScope::Server;
        valid_digest(&self.focus_key)
            && bounds.contains(&self.before.observed_at)
            && bounds.contains(&self.after.observed_at)
            && ObservationBounds::new(&self.before.observed_at, &self.after.observed_at).is_some()
            && self.before.fits_task(before_task)
            && self.after.fits_task(self.after_task.as_ref())
            && self.page.as_ref().is_none_or(|page| {
                page.is_valid()
                    && page
                        .target
                        .as_ref()
                        .is_none_or(|target| of_a_server || matches!(target.scope, PageTargetScope::RequestDatabase))
                    && before_task.is_some()
                    && bounds.contains(&page.observed_from)
                    && bounds.contains(&page.observed_until)
            })
            && self.final_target.as_ref().is_none_or(|check| {
                bounds.contains(&check.observed_at)
                    && check.target.is_valid()
                    && matches!(check.target.scope, PageTargetScope::RequestDatabase)
                    && ObservationBounds::new(&check.observed_at, &self.after.observed_at).is_some()
                    && self.page.as_ref().is_some_and(|page| {
                        ObservationBounds::new(&page.observed_until, &check.observed_at).is_some()
                            && page.observed_address.is_some_and(|address| address.matches_header(&check.target.header))
                    })
            })
            && (self.target_state != PageWriterTargetState::NoLongerObserved || self.after.original_wait_not_observed())
            && (self.target_state != PageWriterTargetState::NotCompared
                || (of_a_server || self.page.as_ref().is_some_and(|page| page.target.is_none()))
                    && self.final_target.is_none()
                    && self.after.wait == PageWaitRelation::OriginalObserved)
            && (self.target_state != PageWriterTargetState::CurrentMapped
                || self.page.as_ref().is_some_and(|page| {
                    page.target
                        .as_ref()
                        .zip(self.final_target.as_ref())
                        .is_some_and(|(target, check)| check.target.is_still(target) == Some(true))
                }))
    }

    /// Whether the question was about a request of one database or of a whole server.
    pub fn measured_in(&self) -> MeasurementScope {
        match self.before.database_writable {
            Some(_) => MeasurementScope::Database,
            None => MeasurementScope::Server,
        }
    }

    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        serde_json::to_vec(&("page-task-holder-v1", &self.focus_key))
            .map(|bytes| digest(&bytes))
            .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }

    pub fn redact_for_grammar(&mut self, grammar: &GrammarProfile) {
        if let Some(page) = &mut self.page {
            page.redact_for_grammar(grammar);
        }
        self.before.holder.redact_for_grammar(grammar);
        self.after.holder.redact_for_grammar(grammar);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};

    #[test]
    fn a_statement_that_is_too_large_does_not_stop_the_read_of_a_holder() {
        let oversized = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized };
        let unavailable = DefinitionPayload::Unavailable { reason: PayloadUnavailable::SourceUnavailable };
        let not_collected = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };

        assert_eq!(
            HolderRead::stopped(Some(UnreadTasks::RightMissing), [&oversized]),
            Some(CollectionStop::SourceUnavailable)
        );
        assert_eq!(HolderRead::stopped(None, [&oversized, &unavailable]), Some(CollectionStop::SourceUnavailable));
        assert_eq!(HolderRead::stopped(None, [&oversized, &not_collected]), None);
    }

    #[test]
    fn holder_scope_header_requires_one_incomplete_source_matching_writability_and_monotonic_bounds() {
        let incomplete = [culprit_model::StateSourceCoverage::observed("page-task-holders".into(), 1, false)];
        let complete = [culprit_model::StateSourceCoverage::observed("page-task-holders".into(), 1, true)];
        let two = [incomplete[0].clone(), incomplete[0].clone()];
        let earlier = "2026-01-01T00:00:00Z";
        let later = "2026-01-01T00:01:00Z";

        assert!(validates_scope_header(1, &incomplete, Some(true), Some(true), earlier, later));
        assert!(validates_scope_header(1, &incomplete, Some(false), Some(false), earlier, earlier));
        assert!(!validates_scope_header(0, &incomplete, Some(true), Some(true), earlier, later));
        assert!(!validates_scope_header(2, &incomplete, Some(true), Some(true), earlier, later));
        assert!(!validates_scope_header(1, &[], Some(true), Some(true), earlier, later));
        assert!(!validates_scope_header(1, &two, Some(true), Some(true), earlier, later));
        assert!(!validates_scope_header(1, &complete, Some(true), Some(true), earlier, later));
        assert!(validates_scope_header(1, &incomplete, None, None, earlier, later), "a server has no role");
        assert!(!validates_scope_header(1, &incomplete, None, Some(true), earlier, later));
        assert!(!validates_scope_header(1, &incomplete, Some(true), Some(false), earlier, later));
        assert!(!validates_scope_header(1, &incomplete, Some(true), Some(true), later, earlier));
    }
}
