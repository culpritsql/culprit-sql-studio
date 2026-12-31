//! Evidence shared by the SQL Server participant and its published activity observation.
use culprit_model::{
    ActivityKey, ActivityScopeBasis, Counter, NativeIdentity, dialect::GrammarProfile, plan::DefinitionPayload,
};

use culprit_model::ObservationBounds;
use culprit_protocol::activity::{
    ActivityLock, ActivityRequestFocus, NativeSessionDetails, RequestCode, RequestPoint, RequestSession, RequestWork,
};
use culprit_protocol::{ActivityWaitClass, NativeReadContext};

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
    /// How long it has waited by now. `None` if it doesn't wait, or if the engine didn't say.
    fn waited_ms(&self) -> Option<u64>;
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
    fn waited_ms(&self) -> Option<u64> {
        self.wait.as_ref()?.elapsed_ms.map(Counter::get)
    }
}

/// Whether a question that was asked later is about the request in the row that opened the incident: the same request at
/// the same statement, seen by the same source on a server that hasn't restarted or changed its role.
pub(crate) fn is_about_original<N: RequestSession, L: ActivityLock>(
    asked: &ActivityRequestFocus<RequestPoint<N, L>>,
    source: &str,
    context: &NativeReadContext,
    actor: &RequestPoint<N, L>,
) -> bool {
    asked.source == source
        && asked.partition == context.partition
        && asked.database_writable == context.database_writable
        && asked.original.key == actor.key
        && asked.original.work().goes_on_as(actor.work())
        && context.has_qualified_local_owner()
        && asked.target.same_resource(&context.target)
}

/// Native work must qualify the original request before issuing a bounded follow-up.
pub trait MssqlRequestFocus {
    fn is_page_wait_tasks_focus(&self, context: &NativeReadContext) -> bool;
    fn is_compilation_admission_focus(&self) -> bool;
    fn is_request_memory_focus(&self) -> bool;
    fn output_memory_wait(&self) -> Option<&str>;
    /// Its client takes the result too slowly.
    fn waits_for_its_client(&self) -> bool;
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

    fn waits_for_its_client(&self) -> bool {
        self.output_memory_wait().is_some_and(is_result_output)
    }
}

fn local_wait<N: RequestSession, L: ActivityLock>(
    focus: &ActivityRequestFocus<RequestPoint<N, L>>,
) -> Option<&culprit_protocol::activity::ActivityWait<L>> {
    if focus.target.engine() != crate::ID
        || !focus.is_valid()
        || focus.original.work() == RequestWork::Unnamed
        || focus.original.scope != ActivityScopeBasis::RequestDatabase
        || focus.partition.member().is_none()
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::page_waits;

    /// A session can be connected to this database while its request runs in another one. What it waits for there says nothing
    /// about this database.
    #[test]
    fn only_a_request_of_this_database_waits_here_for_memory_or_for_its_client() {
        let mut focus = page_waits::identified_request();
        let wait = focus.original.wait.as_mut().unwrap();
        (wait.class, wait.native_type, wait.identified_resources) = (None, Some("ASYNC_NETWORK_IO".into()), vec![]);
        assert!(focus.is_valid() && focus.waits_for_its_client() && focus.is_request_memory_focus());
        focus.original.scope = ActivityScopeBasis::SessionDatabase;
        assert!(focus.is_valid());
        assert!(!focus.waits_for_its_client() && !focus.is_request_memory_focus());
    }
}
