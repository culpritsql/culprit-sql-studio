//! A SQL Server follow-up is authorized by one concrete prerequisite. Live selection
//! and retained answers must agree on the question, original receipt and request.
use super::{
    MssqlQuestion,
    current_work::{CurrentWorkSelection, admits_relational_input, valid_work_receipt},
    named_statement::NamedStatement,
};
use crate::{
    operations::compiler_receipts::is_compiler_receipt,
    plan_cache::runtime::CachedStatementContext,
    plan_capture::cache::CacheSelection,
    query_store::identity::{query_store_owner, query_store_query_identity_is_complete},
    request_work::{
        execution_profile::MssqlParallelExchangeWait, memory::receipts::is_grant_receipt,
        participant::MssqlRequestFocus,
    },
};
use culprit_model::{NativeActivityIdentity, NativeQueryIdentity, ObservationBounds, i18n::Message};
use culprit_protocol::{
    ActivityWaitClass, CollectionTarget, DiagnosticEvidenceRef, QueryIdGeneration, SourcePartition, TelemetryStream,
    activity::{ActivityFocusSource, ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession, RequestWork},
    own_followups::{FollowupHost, RecordedProof, StartsFrom},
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
            && request.request_origin().is_placed()
            && Self::exchange(request) == *exchange_wait
            && ObservationBounds::new(&request.original_observed_at, observed_until).is_some()
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
pub enum MssqlPrerequisite<Row> {
    /// The row of the waiting request in the earlier answer. Its capture has the gateways too.
    CompilationAdmission {
        observation: Box<DiagnosticEvidenceRef>,
    },
    ObservedLogRateWait,
    ObservedCleanupBoundary {
        session: NativeActivityIdentity,
        transaction: NativeActivityIdentity,
    },
    ObservedQueryHistoryFailure {
        query: NativeQueryIdentity,
        /// The ID of the query means this one only there.
        query_ids: QueryIdGeneration,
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
    /// Those that the answer about the incident names, with what each of them had of the resource that ran short. The row
    /// of the answer is the one about the request of the incident.
    AnsweredStatements {
        observation: Box<DiagnosticEvidenceRef>,
        statements: Vec<NamedStatement>,
    },
    /// The one that keeps too much of tempdb, as the row of the incident itself names it.
    ObservedAllocation {
        statement: Box<NamedStatement>,
    },
    /// The one at which a poll saw a request that had run for long. A moment later the request was no longer there.
    ObservedEndedRequest {
        request: Box<ActivityRequestFocus<Row>>,
        statement: Box<NamedStatement>,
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
        RequestPoint<N, L>: Clone + PartialEq,
    {
        if source.target_partition().0.engine() != crate::ID {
            return false;
        }
        let local_request = || {
            crate::request_work::works_there(original.scope)
                && N::profile_for_engine(&crate::ID)
                    .is_some_and(|profile| original.has_session_generation_authority_for_profile(profile))
        };
        let observed_wait =
            |class| local_request() && original.wait.as_ref().is_some_and(|wait| wait.class == Some(class));
        match self {
            Self::ObservedCurrentExecutionRequest(proof) => {
                proof.request.is_about(original) && &proof.request.parent == basis
            }
            Self::ObservedClientOutputWait { request } | Self::ObservedEndedRequest { request, .. } => {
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
            // The statement of the basis itself, or of a request that has what it waits for.
            Self::AnsweredStatements { .. } => local_request(),
            Self::ObservedQueryHistoryFailure { .. }
            | Self::ObservedCleanupBoundary { .. }
            | Self::ObservedAllocation { .. } => false,
        }
    }

    pub fn is_valid_for(&self, question: MssqlQuestion) -> bool {
        self.question() == question
            && match self {
                Self::CompilationAdmission { observation } => is_compiler_receipt(observation),
                Self::ObservedQueryHistoryFailure { query, .. } => query_store_query_identity_is_complete(query),
                Self::ObservedLogRateWait | Self::ObservedWorkerQueue => true,
                Self::ObservedClientOutputWait { request } => request.output_memory_wait().is_some(),
                Self::ObservedCurrentExecutionRequest(proof) => proof.is_valid(),
                Self::ObservedCurrentRequestPlan { observation, context, observed_from, observed_until } => {
                    valid_work_receipt(observation) && admits_relational_input(context, observed_from, observed_until)
                }
                Self::AnsweredStatements { observation, statements } => {
                    is_grant_receipt(observation) && NamedStatement::are_askable(statements)
                }
                Self::ObservedAllocation { statement } => {
                    NamedStatement::are_askable(std::slice::from_ref(statement.as_ref()))
                }
                Self::ObservedEndedRequest { request, statement } => {
                    request.is_valid()
                        && request.target.engine() == crate::ID
                        && NamedStatement::are_askable(std::slice::from_ref(statement.as_ref()))
                }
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
            Self::AnsweredStatements { .. } | Self::ObservedAllocation { .. } | Self::ObservedEndedRequest { .. } => {
                MssqlQuestion::StatementDefinitions
            }
        }
    }
    pub fn observation(&self) -> Option<&DiagnosticEvidenceRef> {
        match self {
            Self::CompilationAdmission { observation }
            | Self::AnsweredStatements { observation, .. }
            | Self::ObservedCurrentRequestPlan { observation, .. }
            | Self::ObservedCurrentExecutionRequest(CurrentExecutionPrerequisite { observation, .. }) => {
                Some(observation)
            }
            _ => None,
        }
    }
    pub fn compilation_admission(&self) -> Option<&DiagnosticEvidenceRef> {
        if let Self::CompilationAdmission { observation } = self { Some(observation) } else { None }
    }
    pub fn accepts_basis(&self, basis: &DiagnosticEvidenceRef, target: &CollectionTarget) -> bool {
        match self {
            Self::ObservedCurrentExecutionRequest(proof) => {
                proof.request.parent == *basis
                    && proof.request.target == *target
                    && proof.observation.capture != basis.capture
            }
            Self::AnsweredStatements { observation, .. } => {
                basis.is_for_stream(TelemetryStream::ActivityObservations) && observation.capture != basis.capture
            }
            Self::ObservedClientOutputWait { request } | Self::ObservedEndedRequest { request, .. } => {
                basis.is_for_stream(TelemetryStream::ActivityObservations)
                    && request.parent == *basis
                    && request.target == *target
            }
            Self::ObservedQueryHistoryFailure { .. } => basis.is_for_stream(TelemetryStream::QueryRuntime),
            Self::ObservedWorkerQueue => {
                basis.is_for_stream(TelemetryStream::ActivityObservations)
                    || basis.is_for_stream(TelemetryStream::OperationalSamples)
            }
            Self::ObservedCleanupBoundary { .. } | Self::ObservedAllocation { .. } => {
                basis.is_for_stream(TelemetryStream::OperationalSamples)
            }
            _ => basis.is_for_stream(TelemetryStream::ActivityObservations),
        }
    }

    /// The statements whose texts and plans this question asks for.
    pub fn statements(&self) -> Option<&[NamedStatement]> {
        match self {
            Self::AnsweredStatements { statements, .. } => Some(statements),
            Self::ObservedAllocation { statement } | Self::ObservedEndedRequest { statement, .. } => {
                Some(std::slice::from_ref(statement.as_ref()))
            }
            _ => None,
        }
    }

    /// What the plan cache is asked for.
    pub fn cache_selection(&self) -> Option<CacheSelection> {
        match self {
            Self::ObservedCurrentRequestPlan { context, .. } => Some(CacheSelection::Plan(context.clone())),
            _ => {
                let locators = self.statements()?.iter().map(|named| named.locator.clone());
                Some(CacheSelection::Statements(locators.collect()))
            }
        }
    }

    pub fn output_wait_request(&self) -> Option<&ActivityRequestFocus<Row>> {
        if let Self::ObservedClientOutputWait { request } = self { Some(request) } else { None }
    }

    pub fn result_query(&self) -> Option<&NativeQueryIdentity> {
        if let Self::ObservedQueryHistoryFailure { query, .. } = self { Some(query) } else { None }
    }

    /// The query of a failed run, if its original has `history` and the answer is from the same Query Store. The server
    /// compared its own state with the one in the question before it answered.
    pub fn query_in(
        &self,
        history: &QueryIdGeneration,
        original: (&CollectionTarget, &SourcePartition),
        answer: (&CollectionTarget, &SourcePartition),
    ) -> Option<&NativeQueryIdentity> {
        let Self::ObservedQueryHistoryFailure { query, query_ids } = self else { return None };
        let owner = |(target, partition)| query_store_owner(target, partition, query_ids);
        let expected = owner(original)?;
        (query_ids == history && owner(answer) == Some(expected)).then_some(query)
    }

    pub fn execution(&self) -> Option<&CurrentExecutionPrerequisite<Row>> {
        if let Self::ObservedCurrentExecutionRequest(proof) = self { Some(proof) } else { None }
    }
}

impl<Host, N: RequestSession, L: ActivityLock> RecordedProof<Host> for MssqlPrerequisite<RequestPoint<N, L>>
where
    Host: FollowupHost<Activity = RequestPoint<N, L>>,
{
    fn justifies(&self, basis: &DiagnosticEvidenceRef, target: &CollectionTarget) -> bool {
        self.is_valid_for(self.question()) && self.accepts_basis(basis, target)
    }

    fn starts_from(&self) -> StartsFrom {
        if matches!(self, Self::ObservedCleanupBoundary { .. }) { StartsFrom::Latest } else { StartsFrom::First }
    }

    fn request(&self) -> Option<&ActivityRequestFocus<RequestPoint<N, L>>> {
        self.recorded_execution_request().or_else(|| self.output_wait_request())
    }

    fn output_wait(&self) -> Option<&ActivityRequestFocus<RequestPoint<N, L>>> {
        self.output_wait_request()
    }

    fn references(&self) -> Vec<&DiagnosticEvidenceRef> {
        self.observation().into_iter().collect()
    }

    fn observation(&self) -> Option<&DiagnosticEvidenceRef> {
        self.observation()
    }

    fn selects_rows(&self) -> bool {
        self.result_query().is_some()
    }

    fn history(&self) -> Vec<Message> {
        self.result_query().map(|_| crate::incident_history::compilation_prerequisite()).into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{read_sources::activity::MSSQL_CURRENT_REQUEST_WORK, test_support::page_waits};
    use culprit_protocol::NativeRecordIdentity;
    use std::collections::BTreeMap;

    #[test]
    fn a_request_whose_copy_of_the_database_is_unknown_is_no_reason_to_read_its_operators() {
        let request = page_waits::identified_request();
        let source = MSSQL_CURRENT_REQUEST_WORK.id.to_owned();
        let mut proof = CurrentExecutionPrerequisite {
            observation: Box::new(page_waits::reference(
                NativeRecordIdentity::Operational { source, key: "work".into() },
                0,
            )),
            observed_until: request.original_observed_at.clone(),
            request: Box::new(request),
            exchange_wait: None,
        };
        assert!(proof.is_valid());
        proof.request.database_writable = None;
        assert!(proof.request.is_valid() && !proof.is_valid());
    }

    #[test]
    fn a_failed_run_is_looked_up_only_in_its_own_query_store() {
        let (local, _) = crate::authority::fixture::local();
        let CollectionTarget::Database(mut database) = local.target.clone() else { panic!("native database fixture") };
        database.incarnation = None;
        let shop = CollectionTarget::Database(database.clone());
        database.database = "stock".into();
        let stock = CollectionTarget::Database(database);
        let (before, after) = (QueryIdGeneration::Known { id: "before".into() }, QueryIdGeneration::InTarget);
        let query = NativeQueryIdentity { query_id: "7".into(), qualifiers: BTreeMap::new() };
        let failed = |query_ids: &QueryIdGeneration| {
            let query_ids = query_ids.clone();
            MssqlPrerequisite::<()>::ObservedQueryHistoryFailure { query: query.clone(), query_ids }
        };
        let found = |asked: &QueryIdGeneration, history: &QueryIdGeneration, answer: &CollectionTarget| {
            // The history names no server, and the answer names the one that gave it.
            let same = |by| failed(asked).query_in(history, (&shop, &SourcePartition::Target), (answer, by)).cloned();
            let found = same(&SourcePartition::Target);
            assert_eq!(same(&local.partition), found, "{answer:?}");
            found
        };
        assert_eq!(found(&before, &before, &shop), Some(query.clone()));
        assert_eq!(found(&before, &before, &stock), None, "another database");
        assert_eq!(found(&before, &after, &shop), None, "the original is from another state of the database");
        assert_eq!(found(&after, &after, &shop), None, "nobody knows which state it was");
    }
}
