//! One selected, still-current request's operator/thread point. Native bigint counters stay exact.
//! Task/worker associations are checked at their own endpoints; a partial profile is never a whole query.
use crate::row::{is_address, is_bigint};
use crate::{
    plan_cache::{
        definitions::{MssqlModuleParameters, MssqlRelationalInputBinding, MssqlRelationalInputProof},
        runtime::CachedStatementContext,
    },
    request_work::{
        original::{
            MAX_CURRENT_REQUEST_WORK_PLAN_BYTES, MssqlCurrentRequestPlan, MssqlCurrentRequestWork, MssqlRunsMissing,
        },
        workers::{MAX_WORKER_TASKS, MssqlWorkerTask, MssqlWorkerWait},
    },
};
use culprit_model::redact::public;
use culprit_model::{
    ActivityKey, Counter, NativeIdentity, OriginalDigest, Result,
    dialect::GrammarProfile,
    identity::{FocusedRequestBinding, FocusedRequestMembership},
    plan::{
        DefinitionPayload, NodeKind,
        facts::{RelationalInput, RelationalInputKind},
    },
    time::{ObservationBounds, canonical_time},
    valid_digest,
    workload::StatementOrigin,
};
use culprit_protocol::activity::{ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession};
use culprit_protocol::request_work::RequestOrigin;
use culprit_protocol::{
    CollectionStop, DiagnosticEvidenceRef, NativeReadContext, request_work::MAX_CURRENT_REQUEST_WORK_SQL_BYTES,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

mod evidence;
mod input_rows;
mod operator_context;
mod operators;
mod output_rows;
pub mod projection;
mod proofs;
mod relational_inputs;
pub mod report;
pub use evidence::{
    CurrentExecutionProfileEvidence, ExecutionProfileNodeEvidence, ExecutionProfileThreadEvidence,
    ExecutionTaskContext, ExecutionThreadRange,
};
pub use input_rows::{ExecutionInputRows, ExecutionInputRowsUnavailable};
pub use operator_context::{
    ExecutionTaskWaitKind, ParallelOperatorContext, ParallelOperatorContextGap, ParallelOperatorObservation,
};
pub use operators::{MssqlExecutionOperator, MssqlExecutionOperators, MssqlExecutionOperatorsUnavailable};
pub use output_rows::OutputRowsSoFar;
pub use proofs::{bind_execution_relational_inputs, execution_relational_inputs_match};
pub use relational_inputs::MssqlExecutionRelationalInputs;

/// The host authenticates the original activity receipt and retains its activity graph.
pub trait ExecutionFocus {
    fn origin(&self) -> RequestOrigin<'_>;
    fn parent(&self) -> &DiagnosticEvidenceRef;
    fn fits_original_source(&self, context: &NativeReadContext) -> bool;

    fn actor(&self) -> &ActivityKey {
        self.origin().actor
    }

    fn statement_identity(&self) -> Option<&NativeIdentity> {
        self.origin().statement_identity
    }
}

pub trait ExecutionFocusRedaction {
    fn redact_original(&mut self, grammar: &GrammarProfile);
}

impl<N: RequestSession, L: ActivityLock> ExecutionFocus for ActivityRequestFocus<RequestPoint<N, L>> {
    fn origin(&self) -> RequestOrigin<'_> {
        self.request_origin()
    }

    fn parent(&self) -> &DiagnosticEvidenceRef {
        &self.parent
    }

    fn fits_original_source(&self, context: &NativeReadContext) -> bool {
        self.is_valid()
            && self.target.engine() == crate::ID
            && self
                .statement_identity
                .as_ref()
                .is_some_and(|statement| super::matches_identity(&self.original.key, self.original.scope, statement))
            && self.request_origin().follows_scope(context)
    }
}

impl<N, L> ExecutionFocusRedaction for ActivityRequestFocus<RequestPoint<N, L>> {
    fn redact_original(&mut self, grammar: &GrammarProfile) {
        self.original.redact_for_grammar(grammar);
    }
}

#[derive(Clone)]
pub struct NativeExecutionFocus {
    pub origin: culprit_protocol::request_work::NativeRequestOrigin,
    pub parent: DiagnosticEvidenceRef,
}

impl NativeExecutionFocus {
    pub fn from_original<N: RequestSession, L: ActivityLock>(
        focus: &ActivityRequestFocus<RequestPoint<N, L>>,
    ) -> Result<Self> {
        Ok(Self { origin: super::original::current_work_origin(focus)?, parent: focus.parent.clone() })
    }
}

impl ExecutionFocus for NativeExecutionFocus {
    fn origin(&self) -> RequestOrigin<'_> {
        self.origin.as_origin()
    }

    fn parent(&self) -> &DiagnosticEvidenceRef {
        &self.parent
    }

    fn fits_original_source(&self, context: &NativeReadContext) -> bool {
        self.origin.as_origin().follows_scope(context)
    }
}

pub type NativeExecutionPoint = MssqlCurrentExecutionProfilePoint<NativeExecutionFocus>;

/// Documented native exchange codes, separate from an adverse verdict or a physical-I/O/data-skew claim.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum MssqlParallelExchangeWait {
    Producer,
    Consumer,
    PortSynchronization,
    ConsumerSynchronization,
    RowsetSynchronization,
}
impl MssqlParallelExchangeWait {
    pub fn from_native(native: &str) -> Option<Self> {
        match native {
            "CXPACKET" => Some(Self::Producer),
            "CXCONSUMER" => Some(Self::Consumer),
            "CXSYNC_PORT" => Some(Self::PortSynchronization),
            "CXSYNC_CONSUMER" => Some(Self::ConsumerSynchronization),
            "CXROWSET_SYNC" => Some(Self::RowsetSynchronization),
            _ => None,
        }
    }
}

pub const CURRENT_EXECUTION_PROFILE_SOURCE: &str = "current-execution-profile";

/// The answer to a question about a running plan, with the numbers that it lacks.
pub struct ExecutionProfileRead {
    pub point: Box<NativeExecutionPoint>,
    pub hidden: crate::local_source::HiddenServer,
    pub unread_counts: Vec<culprit_model::coverage::UnreadCount>,
}

impl ExecutionProfileRead {
    pub fn coverage(&self) -> culprit_model::StateSourceCoverage {
        self.hidden.mark(observed_coverage().with_unread_counts(self.unread_counts.clone()))
    }
}

/// Visibility of a dynamic operator/thread point never attests a whole execution or finished siblings.
fn observed_coverage() -> culprit_model::StateSourceCoverage {
    culprit_model::StateSourceCoverage::partial(
        CURRENT_EXECUTION_PROFILE_SOURCE.into(),
        1,
        culprit_model::coverage::WhyPartial::RunningPlan,
    )
}
pub const MAX_EXECUTION_PROFILE_ROWS: usize = 512;
/// Presentation only; every native node/thread remains durable in the original point.
pub const MAX_PRESENTED_EXECUTION_NODES: usize = 16;
pub const MAX_EXECUTION_PROFILE_PREDICATE_BYTES: usize = 4096;

/// NULL and signed native bigint values remain distinct from an interpretable nonnegative count/duration.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlOperatorThreadCounters {
    #[serde(deserialize_with = "Option::deserialize")]
    pub rows_returned: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub rows_read: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub estimated_rows: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub elapsed_ms: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub cpu_ms: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub logical_reads: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub physical_reads: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub read_ahead_reads: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub spill_write_pages: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub end_of_scans: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub scans: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub rebinds: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub rewinds: Option<String>,
}
impl MssqlOperatorThreadCounters {
    pub fn is_valid(&self) -> bool {
        [
            &self.rows_returned,
            &self.rows_read,
            &self.estimated_rows,
            &self.elapsed_ms,
            &self.cpu_ms,
            &self.logical_reads,
            &self.physical_reads,
            &self.read_ahead_reads,
            &self.spill_write_pages,
            &self.end_of_scans,
            &self.scans,
            &self.rebinds,
            &self.rewinds,
        ]
        .into_iter()
        .flatten()
        .all(|value| is_bigint(value))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlOperatorThreadProfile {
    pub node_id: u32,
    pub thread_id: u32,
    #[serde(deserialize_with = "Option::deserialize")]
    pub task_address: Option<String>,
    pub physical_operator: String,
    pub counters: MssqlOperatorThreadCounters,
    /// Native tick origin is not UTC. A close tick alone cannot establish completion of absent siblings.
    #[serde(deserialize_with = "Option::deserialize")]
    pub open_ticks: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub close_ticks: Option<String>,
    /// Source-reported operator context. It does not establish current catalog ownership or incarnation.
    #[serde(deserialize_with = "Option::deserialize")]
    pub database_id: Option<i16>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub object_id: Option<i32>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub index_id: Option<i32>,
}
impl MssqlOperatorThreadProfile {
    pub fn is_valid(&self) -> bool {
        self.node_id <= i32::MAX as u32
            && self.thread_id <= i32::MAX as u32
            && self.task_address.as_deref().is_none_or(is_address)
            && !self.physical_operator.is_empty()
            && self.physical_operator.encode_utf16().count() <= 256
            && !self.physical_operator.chars().any(char::is_control)
            && self.counters.is_valid()
            && [&self.open_ticks, &self.close_ticks].into_iter().flatten().all(|value| is_bigint(value))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlSelectedWorkerPoint {
    pub observed_at: String,
    pub tasks: Vec<MssqlWorkerTask>,
    pub limited: bool,
}
impl MssqlSelectedWorkerPoint {
    fn is_valid(&self, actor: &ActivityKey) -> bool {
        let mut addresses = BTreeSet::new();
        let mut workers = BTreeSet::new();
        canonical_time(&self.observed_at).is_ok()
            && self.tasks.len() <= MAX_WORKER_TASKS
            && self.tasks.iter().all(|task| {
                task.is_valid()
                    && addresses.insert(&task.address)
                    && task.assigned_worker().is_none_or(|worker| workers.insert(&worker.address))
                    && task.session_id.map(|value| value.to_string()).as_deref() == Some(actor.session.id.as_str())
                    && task.request_id.map(|value| value.to_string()).as_deref()
                        == actor.request.as_ref().map(|request| request.id.as_str())
            })
    }
    /// Equal addresses alone never identify an assigned worker or its request generation.
    pub fn same_assigned_task<'a>(
        &'a self,
        other: &'a Self,
        actor: &ActivityKey,
        address: &str,
    ) -> Option<&'a MssqlWorkerTask> {
        let before = self.tasks.iter().find(|task| task.address == address)?;
        let after = other.tasks.iter().find(|task| task.address == address)?;
        let left = before.assigned_worker()?;
        let right = after.assigned_worker()?;
        (before.request.as_ref() == Some(actor)
            && after.request.as_ref() == Some(actor)
            && before.execution_context_id == after.execution_context_id
            && before.scheduler_id == after.scheduler_id
            && before.parent_node_id == after.parent_node_id
            && left.address == right.address
            && left.created_ms_ticks == right.created_ms_ticks
            && left.task_bound_ms_ticks == right.task_bound_ms_ticks)
            .then_some(after)
    }
}

/// The request's workers before and after its profile. SQL Server can hide them from a login that still sees the
/// request and its plan, so an answer without them says why it has none.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum MssqlSelectedWorkers {
    Observed { before: MssqlSelectedWorkerPoint, after: MssqlSelectedWorkerPoint },
    NotCollected,
    PermissionDenied,
}
impl MssqlSelectedWorkers {
    pub fn points(&self) -> Option<(&MssqlSelectedWorkerPoint, &MssqlSelectedWorkerPoint)> {
        match self {
            Self::Observed { before, after } => Some((before, after)),
            Self::NotCollected | Self::PermissionDenied => None,
        }
    }
    fn surround(&self, from: &str, until: &str) -> bool {
        match self {
            Self::Observed { before, after } => {
                ObservationBounds::new(&before.observed_at, from).is_some()
                    && ObservationBounds::new(until, &after.observed_at).is_some()
            }
            Self::NotCollected => false,
            Self::PermissionDenied => true,
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum MssqlExecutionProfilesUnavailable {
    NotObserved,
    ParticipantChanged,
    UnverifiedParticipant,
    PlanUnavailable,
    PlanChanged,
    Unsupported,
    MetadataHidden,
    LayoutUnavailable,
    PermissionDenied,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum MssqlExecutionProfiles {
    Observed {
        observed_from: String,
        observed_until: String,
        rows: Vec<MssqlOperatorThreadProfile>,
        limited: bool,
        operators: MssqlExecutionOperators,
    },
    Unavailable {
        reason: MssqlExecutionProfilesUnavailable,
    },
}
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum ExecutionProfileAvailability {
    Observed,
    NotObserved,
    Unavailable { reason: MssqlExecutionProfilesUnavailable },
}
impl MssqlExecutionProfiles {
    pub fn availability(&self) -> ExecutionProfileAvailability {
        match self {
            Self::Observed { rows, .. } if rows.is_empty() => ExecutionProfileAvailability::NotObserved,
            Self::Observed { .. } => ExecutionProfileAvailability::Observed,
            Self::Unavailable { reason } => ExecutionProfileAvailability::Unavailable { reason: *reason },
        }
    }
    fn fits_point<Focus>(&self, point: &MssqlCurrentExecutionProfilePoint<Focus>) -> bool {
        match self {
            Self::Observed { observed_from, observed_until, rows, limited, operators } => {
                let mut keys = BTreeSet::new();
                ObservationBounds::new(observed_from, observed_until).is_some()
                    && point.work.as_ref().is_some_and(|work| work.request_plan.is_some())
                    && point.workers.surround(observed_from, observed_until)
                    && point.binding == FocusedRequestBinding::Matched
                    && point.membership == FocusedRequestMembership::Observed
                    && rows.len() <= MAX_EXECUTION_PROFILE_ROWS
                    && (!*limited || !rows.is_empty())
                    && rows.iter().all(|row| row.is_valid() && keys.insert((row.node_id, row.thread_id)))
                    && operators.fits_point(point, rows)
            }
            Self::Unavailable { .. } => true,
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlCurrentExecutionProfilePoint<Focus> {
    pub context: NativeReadContext,
    pub focus: Box<Focus>,
    pub observed_at: String,
    pub checked_until: String,
    pub binding: FocusedRequestBinding,
    pub membership: FocusedRequestMembership,
    pub statement: DefinitionPayload,
    #[serde(deserialize_with = "Option::deserialize")]
    pub work: Option<Box<MssqlCurrentRequestWork>>,
    pub workers: MssqlSelectedWorkers,
    pub profiles: MssqlExecutionProfiles,
    #[serde(deserialize_with = "Option::deserialize")]
    pub relational_inputs: Option<Box<MssqlExecutionRelationalInputs>>,
}
impl NativeExecutionPoint {
    /// A native answer must return exactly the owner admitted for this request. Replacing
    /// the provisional focus before checking it would erase a conflicting member or role.
    pub fn bind_original<Row: Clone>(
        self,
        focus: &ActivityRequestFocus<Row>,
    ) -> Result<Box<MssqlCurrentExecutionProfilePoint<ActivityRequestFocus<Row>>>>
    where
        ActivityRequestFocus<Row>: ExecutionFocus,
    {
        if self.focus.parent() != focus.parent() || self.focus.origin() != focus.origin() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        let point = Box::new(MssqlCurrentExecutionProfilePoint {
            context: self.context,
            focus: Box::new(focus.clone()),
            observed_at: self.observed_at,
            checked_until: self.checked_until,
            binding: self.binding,
            membership: self.membership,
            statement: self.statement,
            work: self.work,
            workers: self.workers,
            profiles: self.profiles,
            relational_inputs: self.relational_inputs,
        });
        point
            .is_valid()
            .then_some(point)
            .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }
}

pub(crate) fn profile_point_key(
    context: &NativeReadContext,
    focus: &impl ExecutionFocus,
    observed_at: &str,
) -> Result<String> {
    culprit_protocol::capture_id(&(
        "mssql-current-execution-profile-v1",
        context,
        focus.parent(),
        focus.actor(),
        focus.statement_identity(),
        observed_at,
    ))
}

impl<Focus: ExecutionFocus> MssqlCurrentExecutionProfilePoint<Focus> {
    pub fn is_valid(&self) -> bool {
        let Some(bounds) = ObservationBounds::new(&self.context.observed_from, &self.context.observed_until) else {
            return false;
        };
        self.context.has_local_owner()
            && self.context.target.engine() == crate::ID
            && self.context.database_writable.is_some()
            && self.focus.fits_original_source(&self.context)
            && ObservationBounds::new(&self.observed_at, &self.checked_until).is_some()
            && bounds.contains(&self.observed_at)
            && bounds.contains(&self.checked_until)
            && self.statement.is_valid()
            && payload_bounded(&self.statement, MAX_CURRENT_REQUEST_WORK_SQL_BYTES)
            && self.work.as_ref().is_none_or(|work| {
                work.is_valid()
                    && work.checked_until == self.checked_until
                    && self
                        .focus
                        .statement_identity()
                        .is_some_and(|statement| work.current_plan.matches_statement(statement))
                    && work.fits_context(&self.context)
            })
            && match self.membership {
                FocusedRequestMembership::Observed => {
                    self.work.is_some() && self.binding == FocusedRequestBinding::Matched
                }
                _ => self.work.is_none(),
            }
            && self.workers.points().is_none_or(|(before, after)| {
                [before, after].into_iter().all(|point| {
                    point.is_valid(self.focus.actor())
                        && bounds.contains(&point.observed_at)
                        && ObservationBounds::new(&self.observed_at, &point.observed_at).is_some()
                        && ObservationBounds::new(&point.observed_at, &self.checked_until).is_some()
                })
            })
            && self.relational_inputs.as_ref().is_none_or(|inputs| inputs.matches_point(self))
            && self.profiles.fits_point(self)
    }
    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        profile_point_key(&self.context, self.focus.as_ref(), &self.observed_at)
    }
    pub fn redact(&mut self)
    where
        Focus: ExecutionFocusRedaction,
    {
        let Self {
            context,
            focus,
            observed_at,
            checked_until,
            binding,
            membership,
            statement,
            work,
            workers,
            profiles,
            relational_inputs,
        } = self;
        public((context, observed_at, checked_until, binding, membership, workers));
        // Types and columns of the parameters and their digests, without a value.
        public(relational_inputs);
        focus.redact_original(culprit_mssql_portable::PROFILE.grammar());
        redact_sql(statement);
        if let Some(work) = &mut *work {
            work.redact();
        }
        if let MssqlExecutionProfiles::Observed {
            operators: MssqlExecutionOperators::Observed { nodes, plan_sha256, .. },
            ..
        } = profiles
        {
            for node in nodes {
                redact_expr(&mut node.predicate);
                redact_expr(&mut node.seek_predicate);
            }
            if let Some(work) = work
                && let Some(DefinitionPayload::Available { sha256, .. }) =
                    work.current_plan.shown().map(|shown| shown.plan)
            {
                *plan_sha256 = sha256.as_str().to_owned();
            }
        }
    }
}
fn redact_sql(payload: &mut DefinitionPayload) {
    payload.redact_for_grammar(culprit_mssql_portable::PROFILE.grammar());
}
fn redact_expr(payload: &mut DefinitionPayload) {
    if let DefinitionPayload::Available { text, .. } = payload {
        *payload = DefinitionPayload::expression_with_grammar(text, culprit_mssql_portable::PROFILE.grammar());
    }
}
fn payload_bounded(payload: &DefinitionPayload, limit: usize) -> bool {
    match payload {
        DefinitionPayload::Available { text, .. } => text.len() <= limit,
        _ => true,
    }
}

#[cfg(test)]
mod coverage_tests {
    use super::*;

    #[test]
    fn execution_profile_coverage_is_single_record_and_never_complete_scope() {
        let coverage = observed_coverage();
        assert_eq!(coverage.source, CURRENT_EXECUTION_PROFILE_SOURCE);
        assert_eq!(coverage.records, 1);
        assert_eq!(coverage.state, culprit_model::SourceState::Partial);
        assert!(!coverage.complete_scope);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{activity::MssqlActivityPoint, test_support::page_waits};

    #[test]
    fn a_profile_is_bound_only_to_the_request_it_was_read_for() {
        let focus = page_waits::identified_request();
        let context = page_waits::writer().1;
        let bound = |asked: &ActivityRequestFocus<MssqlActivityPoint>| {
            NativeExecutionPoint {
                focus: Box::new(NativeExecutionFocus::from_original(&focus).unwrap()),
                observed_at: context.observed_from.clone(),
                checked_until: context.observed_until.clone(),
                context: context.clone(),
                binding: FocusedRequestBinding::Matched,
                membership: FocusedRequestMembership::NotObserved,
                statement: DefinitionPayload::Unavailable {
                    reason: culprit_model::plan::PayloadUnavailable::NotCollected,
                },
                work: None,
                workers: MssqlSelectedWorkers::NotCollected,
                profiles: MssqlExecutionProfiles::Unavailable {
                    reason: MssqlExecutionProfilesUnavailable::MetadataHidden,
                },
                relational_inputs: None,
            }
            .bind_original(asked)
            .is_ok()
        };
        assert!(bound(&focus));
        let mut earlier = focus.clone();
        earlier.original_observed_at = "2026-11-13T09:59:58Z".into();
        assert!(earlier.is_valid() && !bound(&earlier));
        let mut another_row = focus.clone();
        another_row.parent.row_ordinal += 1;
        assert!(another_row.is_valid() && !bound(&another_row));
    }

    #[test]
    fn a_server_that_hides_its_start_both_times_answers_about_its_own_request() {
        let mut asked = page_waits::identified_request();
        let mut answered = page_waits::writer().1;
        let mut another = answered.clone();
        for partition in [&mut asked.partition, &mut answered.partition] {
            let culprit_protocol::SourcePartition::InstanceLocal { epoch, .. } = partition else { unreachable!() };
            *epoch = None;
        }
        asked.epoch = None;
        let recorded = NativeExecutionFocus::from_original(&asked).unwrap();
        assert!(asked.fits_original_source(&answered) && recorded.fits_original_source(&answered));
        // One that says since when it runs isn't known to be the one that hid it.
        assert!(!asked.fits_original_source(&another) && !recorded.fits_original_source(&another));
        another.partition = answered.partition.clone();
        another.database_writable = Some(false);
        assert!(!asked.fits_original_source(&another) && !recorded.fits_original_source(&another));
    }
}
