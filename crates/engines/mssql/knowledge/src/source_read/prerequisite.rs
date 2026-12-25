//! A SQL Server follow-up is authorized by one concrete prerequisite. Live selection
//! and retained answers must agree on the question, original receipt and request.
use super::{
    MssqlQuestion,
    current_work::{CurrentWorkSelection, admits_relational_input, valid_work_receipt},
    statement_definitions::admits_selection,
};
use crate::{
    operations::compiler_receipts::CompilationAdmissionReport,
    plan_cache::runtime::{CachedStatementContext, CachedStatementLocator},
    plan_capture::cache::CacheSelection,
    query_store::identity::query_store_query_identity_is_complete,
    request_work::{execution_profile::MssqlParallelExchangeWait, participant::MssqlRequestFocus},
};
use culprit_model::{
    ActivityScopeBasis, NativeActivityIdentity, NativeQueryIdentity, ObservationBounds, i18n::Message,
};
use culprit_protocol::{
    ActivityWaitClass, CollectionTarget, DiagnosticEvidenceRef, TelemetryStream,
    activity::{ActivityFocusSource, ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession, RequestWork},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub mod selection;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
pub struct CurrentExecutionPrerequisite<Row> {
    pub observation: Box<DiagnosticEvidenceRef>,
    pub request: Box<ActivityRequestFocus<Row>>,
    pub observed_until: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub exchange_wait: Option<MssqlParallelExchangeWait>,
}

impl<N: RequestSession, L: ActivityLock> CurrentExecutionPrerequisite<RequestPoint<N, L>> {
    fn exchange(request: &ActivityRequestFocus<RequestPoint<N, L>>) -> Option<MssqlParallelExchangeWait> {
        request
            .original
            .wait
            .as_ref()
            .and_then(|wait| wait.native_type.as_deref())
            .and_then(MssqlParallelExchangeWait::from_native)
    }

    fn is_valid(&self) -> bool {
        let Self { observation, request, observed_until, exchange_wait } = self;
        valid_work_receipt(observation)
            && request.is_valid()
            && request.target.engine() == crate::ID
            && request.statement_identity.as_ref().is_some_and(|statement| {
                crate::request_work::matches_identity(&request.original.key, request.original.scope, statement)
            })
            && request.database_writable.is_some()
            && request.partition.native_epoch().is_some()
            && Self::exchange(request) == *exchange_wait
            && ObservationBounds::new(&request.original_observed_at, observed_until).is_some()
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
pub enum MssqlPrerequisite<Row> {
    CompilationAdmission {
        report: Box<CompilationAdmissionReport>,
    },
    ObservedLogRateWait,
    ObservedCleanupBoundary {
        session: NativeActivityIdentity,
        transaction: NativeActivityIdentity,
    },
    ObservedQueryHistoryFailure {
        query: NativeQueryIdentity,
    },
    ObservedWorkerQueue,
    ObservedCurrentExecutionRequest(CurrentExecutionPrerequisite<Row>),
    ObservedClientOutputWait {
        request: Box<ActivityRequestFocus<Row>>,
    },
    ObservedCurrentRequestPlan {
        observation: Box<DiagnosticEvidenceRef>,
        context: Box<CachedStatementContext>,
        observed_from: String,
        observed_until: String,
    },
    /// The statements of the poll or of the runtime counters that the incident began with.
    ObservedStatements {
        statements: Vec<CachedStatementLocator>,
    },
}

impl<N: RequestSession, L: ActivityLock> MssqlPrerequisite<RequestPoint<N, L>> {
    pub fn from_selected_work(
        receipt: &DiagnosticEvidenceRef,
        request: &ActivityRequestFocus<RequestPoint<N, L>>,
        selection: CurrentWorkSelection<'_>,
    ) -> Self
    where
        RequestPoint<N, L>: Clone,
    {
        let observation = Box::new(receipt.clone());
        match selection {
            CurrentWorkSelection::ExecutionProfile { work_until } => {
                Self::ObservedCurrentExecutionRequest(CurrentExecutionPrerequisite {
                    observation,
                    request: Box::new(request.clone()),
                    observed_until: work_until.into(),
                    exchange_wait: CurrentExecutionPrerequisite::exchange(request),
                })
            }
            CurrentWorkSelection::RelationalInput { cache, cache_from, cache_until } => {
                Self::ObservedCurrentRequestPlan {
                    observation,
                    context: Box::new(cache.clone()),
                    observed_from: cache_from.into(),
                    observed_until: cache_until.into(),
                }
            }
        }
    }

    /// Compare the authenticated original activity and the prerequisite selected for it.
    /// Classifying the output wait still needs the caller's admitted profile.
    pub fn matches_activity(
        &self,
        source: &impl ActivityFocusSource,
        original: &RequestPoint<N, L>,
        target: &CollectionTarget,
        basis: &DiagnosticEvidenceRef,
    ) -> bool
    where
        RequestPoint<N, L>: PartialEq,
    {
        if source.target_partition().0.engine() != crate::ID {
            return false;
        }
        let local_request = || {
            original.scope == ActivityScopeBasis::RequestDatabase
                && N::profile_for_engine(&crate::ID)
                    .is_some_and(|profile| original.has_session_generation_authority_for_profile(profile))
        };
        let observed_wait =
            |class| local_request() && original.wait.as_ref().is_some_and(|wait| wait.class == Some(class));
        match self {
            Self::ObservedCurrentExecutionRequest(proof) => {
                original == &proof.request.original && &proof.request.parent == basis
            }
            Self::ObservedClientOutputWait { request } => {
                &request.target == target && request.matches_parent(source, original, basis)
            }
            Self::ObservedCurrentRequestPlan { .. } => {
                local_request()
                    && original.key.request.is_some()
                    && original
                        .statement_identity
                        .as_ref()
                        .is_some_and(|identity| crate::request_work::decode_statement_identity(identity).is_some())
            }
            Self::CompilationAdmission { .. } => observed_wait(ActivityWaitClass::CompilationAdmission),
            Self::ObservedLogRateWait => observed_wait(ActivityWaitClass::LogRateGovernance),
            Self::ObservedWorkerQueue => {
                original.work() != RequestWork::Unnamed && observed_wait(ActivityWaitClass::WorkerQueue)
            }
            // The statement of the basis itself, or the one of a session that it waits for.
            Self::ObservedStatements { .. } => local_request(),
            Self::ObservedQueryHistoryFailure { .. } | Self::ObservedCleanupBoundary { .. } => false,
        }
    }

    pub fn is_valid_for(&self, question: MssqlQuestion) -> bool {
        self.question() == question
            && match self {
                Self::CompilationAdmission { report } => report.is_valid(),
                Self::ObservedQueryHistoryFailure { query } => query_store_query_identity_is_complete(query),
                Self::ObservedLogRateWait | Self::ObservedWorkerQueue => true,
                Self::ObservedClientOutputWait { request } => request.output_memory_wait().is_some(),
                Self::ObservedCurrentExecutionRequest(proof) => proof.is_valid(),
                Self::ObservedCurrentRequestPlan { observation, context, observed_from, observed_until } => {
                    valid_work_receipt(observation) && admits_relational_input(context, observed_from, observed_until)
                }
                Self::ObservedStatements { statements } => admits_selection(statements),
                Self::ObservedCleanupBoundary { session, transaction } => {
                    session.is_valid()
                        && transaction.is_valid()
                        && !session.generation.trim().is_empty()
                        && !transaction.generation.trim().is_empty()
                }
            }
    }
}

impl<Row> MssqlPrerequisite<Row> {
    pub fn question(&self) -> MssqlQuestion {
        match self {
            Self::CompilationAdmission { .. } | Self::ObservedQueryHistoryFailure { .. } => {
                MssqlQuestion::CompilationHistory
            }
            Self::ObservedLogRateWait => MssqlQuestion::HyperscaleLogComponents,
            Self::ObservedWorkerQueue => MssqlQuestion::WorkerStarvation,
            Self::ObservedClientOutputWait { .. } => MssqlQuestion::OutputGrantRetention,
            Self::ObservedCurrentExecutionRequest(_) => MssqlQuestion::CurrentExecutionProfile,
            Self::ObservedCurrentRequestPlan { .. } => MssqlQuestion::RelationalInputContext,
            Self::ObservedCleanupBoundary { .. } => MssqlQuestion::TemporarySpaceContributors,
            Self::ObservedStatements { .. } => MssqlQuestion::StatementDefinitions,
        }
    }
    pub fn references(&self) -> Vec<&DiagnosticEvidenceRef> {
        match self {
            Self::CompilationAdmission { report } => report.references().collect(),
            _ => self.observation().into_iter().collect(),
        }
    }
    pub fn observation(&self) -> Option<&DiagnosticEvidenceRef> {
        match self {
            Self::CompilationAdmission { report } => Some(&report.observation),
            Self::ObservedCurrentRequestPlan { observation, .. }
            | Self::ObservedCurrentExecutionRequest(CurrentExecutionPrerequisite { observation, .. }) => {
                Some(observation)
            }
            _ => None,
        }
    }
    pub fn compilation_admission(&self) -> Option<&CompilationAdmissionReport> {
        if let Self::CompilationAdmission { report } = self { Some(report) } else { None }
    }
    pub fn accepts_basis(&self, basis: &DiagnosticEvidenceRef, target: &CollectionTarget) -> bool {
        match self {
            Self::ObservedCurrentExecutionRequest(proof) => {
                proof.request.parent == *basis
                    && proof.request.target == *target
                    && proof.observation.capture != basis.capture
            }
            Self::ObservedClientOutputWait { request } => {
                basis.is_for_stream(TelemetryStream::ActivityObservations)
                    && request.parent == *basis
                    && request.target == *target
            }
            Self::ObservedQueryHistoryFailure { .. } => basis.is_for_stream(TelemetryStream::QueryRuntime),
            Self::ObservedWorkerQueue | Self::ObservedStatements { .. } => {
                basis.is_for_stream(TelemetryStream::ActivityObservations)
                    || basis.is_for_stream(TelemetryStream::OperationalSamples)
            }
            Self::ObservedCleanupBoundary { .. } => basis.is_for_stream(TelemetryStream::OperationalSamples),
            _ => basis.is_for_stream(TelemetryStream::ActivityObservations),
        }
    }

    /// The statements whose texts and plans this question asks for.
    pub fn statements(&self) -> Option<&[CachedStatementLocator]> {
        if let Self::ObservedStatements { statements } = self { Some(statements) } else { None }
    }

    /// What the plan cache is asked for.
    pub fn cache_selection(&self) -> Option<CacheSelection> {
        match self {
            Self::ObservedCurrentRequestPlan { context, .. } => Some(CacheSelection::Plan(context.clone())),
            Self::ObservedStatements { statements } => Some(CacheSelection::Statements(statements.clone())),
            _ => None,
        }
    }

    pub fn output_wait_request(&self) -> Option<&ActivityRequestFocus<Row>> {
        if let Self::ObservedClientOutputWait { request } = self { Some(request) } else { None }
    }

    pub fn result_query(&self) -> Option<&NativeQueryIdentity> {
        if let Self::ObservedQueryHistoryFailure { query } = self { Some(query) } else { None }
    }

    pub fn requires_latest_original(&self) -> bool {
        matches!(self, Self::ObservedCleanupBoundary { .. })
    }

    pub fn append_history(&self, reasons: &mut Vec<Message>) {
        if self.result_query().is_some() {
            reasons.push(crate::incident_history::compilation_prerequisite());
        }
    }
}
