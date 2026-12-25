//! Evidence shared by the SQL Server participant and its published activity observation.
use culprit_model::{
    ActivityKey, ActivityScopeBasis, NativeIdentity, dialect::GrammarProfile, plan::DefinitionPayload,
};

use culprit_model::ObservationBounds;
use culprit_protocol::activity::{
    ActivityLock, ActivityRequestFocus, NativeSessionDetails, RequestCode, RequestPoint, RequestSession, RequestWork,
};
use culprit_protocol::derived_diagnosis::{
    CachedStatementEvidence, DerivedCaller, DerivedIncidentQuery, DerivedQueryIdentity,
};
use culprit_protocol::{ActivityWaitClass, DiagnosticEvidenceRef, NativeReadContext};

/// The database and native observation interval come from the same measured request read.
/// Keep the checked interval when inspecting a population so every point uses the same bounds.
pub(super) struct RequestCapture<'a> {
    pub(super) context: &'a NativeReadContext,
    pub(super) database: &'a str,
    pub(super) bounds: ObservationBounds,
}

impl<'a> RequestCapture<'a> {
    pub(super) fn new(context: &'a NativeReadContext) -> Option<Self> {
        if context.target.engine() != crate::ID || !context.is_valid() {
            return None;
        }
        Some(Self {
            context,
            database: &context.target.database()?.database,
            bounds: ObservationBounds::new(&context.observed_from, &context.observed_until)?,
        })
    }
}

/// A current statement and a native relationship are separate facts. The latter
/// identifies a request at this point, never the SQL that acquired the resource.
pub enum RequestParticipant<'a, Request> {
    Statement { request: &'a Request, sql: DefinitionPayload },
    Actor { request: &'a Request, role: culprit_model::derived_diagnosis::DerivedCausalRoleKind },
}

impl<N: Clone, L> RequestParticipant<'_, RequestPoint<N, L>> {
    /// Bind an already qualified relationship to its enclosing native observation.
    /// No current request text is attributed to the act of acquiring a resource.
    pub fn bind<Cached: CachedStatementEvidence>(
        self,
        receipt: &DiagnosticEvidenceRef,
    ) -> culprit_model::Result<DerivedIncidentQuery<N, Cached>> {
        match self {
            Self::Statement { request, sql } => {
                Ok(DerivedIncidentQuery::from_qualified_statement(request, sql, receipt.clone()))
            }
            Self::Actor { request, role } => DerivedIncidentQuery::actor(
                vec![receipt.clone()],
                DerivedQueryIdentity::Activity { actor: request.key.clone(), statement: None },
                role,
                DerivedCaller::from_qualified_request(request, receipt),
            ),
        }
    }
}

pub trait RequestObservation {
    fn is_valid(&self) -> bool;
    fn key(&self) -> &ActivityKey;
    fn scope(&self) -> ActivityScopeBasis;
    fn statement(&self) -> &DefinitionPayload;

    fn has_statement(&self) -> bool {
        self.statement().is_available()
    }
    fn statement_identity(&self) -> Option<&NativeIdentity>;
    fn code(&self) -> Option<&RequestCode>;
    fn work(&self) -> RequestWork<'_> {
        RequestWork::new(self.statement_identity(), self.code().map(|code| &code.identity))
    }
    fn fits_database(&self, database: &str) -> bool;
    fn redact_for_grammar(&mut self, grammar: &GrammarProfile);
    fn has_established_session(&self) -> bool;
}

impl<N: NativeSessionDetails, L: ActivityLock> RequestObservation for RequestPoint<N, L> {
    fn is_valid(&self) -> bool {
        self.is_valid()
    }
    fn key(&self) -> &ActivityKey {
        &self.key
    }
    fn scope(&self) -> ActivityScopeBasis {
        self.scope
    }
    fn statement(&self) -> &DefinitionPayload {
        &self.statement
    }
    fn statement_identity(&self) -> Option<&NativeIdentity> {
        self.statement_identity.as_ref()
    }
    fn code(&self) -> Option<&RequestCode> {
        self.code.as_ref()
    }
    fn fits_database(&self, database: &str) -> bool {
        self.database_context_is_consistent(database)
    }
    fn redact_for_grammar(&mut self, grammar: &GrammarProfile) {
        self.redact_for_grammar(grammar);
    }
    fn has_established_session(&self) -> bool {
        self.has_session_generation_authority_for_profile(&culprit_mssql_portable::PROFILE)
    }
}

/// Native work must qualify the original request before issuing a bounded follow-up.
pub trait MssqlRequestFocus {
    fn is_page_wait_tasks_focus(&self, context: &NativeReadContext) -> bool;
    fn is_compilation_admission_focus(&self) -> bool;
    fn is_request_memory_focus(&self) -> bool;
    fn output_memory_wait(&self) -> Option<&str>;
}

impl<N: RequestSession, L: ActivityLock> MssqlRequestFocus for ActivityRequestFocus<RequestPoint<N, L>> {
    fn is_page_wait_tasks_focus(&self, context: &NativeReadContext) -> bool {
        self.target.engine() == crate::ID
            && self.is_valid()
            && self.statement_identity.is_some()
            && self.original.scope == ActivityScopeBasis::RequestDatabase
            && context.has_qualified_local_owner()
            && context.target.database().is_some()
            && context.database_writable.is_some()
            && context.target == self.target
            && context.partition == self.partition
            && context.database_writable == self.database_writable
            && ObservationBounds::new(&context.observed_from, &context.observed_until)
                .is_some_and(|bounds| bounds.contains(&self.original_observed_at))
    }

    fn is_compilation_admission_focus(&self) -> bool {
        local_wait(self).is_some_and(|wait| wait.class == Some(ActivityWaitClass::CompilationAdmission))
    }

    /// A grant follow-up requires the observed native class or SQL Server's specific result-output wait.
    fn is_request_memory_focus(&self) -> bool {
        local_wait(self).is_some_and(|wait| {
            wait.class == Some(ActivityWaitClass::ExecutionGrant)
                || wait.native_type.as_deref().is_some_and(is_result_output)
        })
    }

    fn output_memory_wait(&self) -> Option<&str> {
        local_wait(self)?.native_type.as_deref().filter(|wait| !wait.is_empty())
    }
}

fn local_wait<N: RequestSession, L: ActivityLock>(
    focus: &ActivityRequestFocus<RequestPoint<N, L>>,
) -> Option<&culprit_protocol::activity::ActivityWait<L>> {
    if focus.target.engine() != crate::ID
        || !focus.is_valid()
        || focus.original.work() == RequestWork::Unnamed
        || focus.original.scope != ActivityScopeBasis::RequestDatabase
        || focus.partition.native_epoch().is_none()
    {
        return None;
    }
    focus.original.wait.as_ref()
}

/// The coordinator of a parallel plan waits here for its worker tasks. A page that one of them waits for shows only in
/// the tasks. Any other wait, or none, doesn't say that the request is serial.
pub fn waits_for_its_workers<N, L>(request: &RequestPoint<N, L>) -> bool {
    let wait = request.wait.as_ref().and_then(|wait| wait.native_type.as_deref());
    wait.and_then(crate::activity::waits::native_class) == Some(culprit_model::waits::WaitClass::Parallelism)
}

pub(super) fn is_result_output(native: &str) -> bool {
    crate::activity::waits::mechanism(native) == Some(culprit_model::waits::WaitMechanism::ClientResultOutput)
}
