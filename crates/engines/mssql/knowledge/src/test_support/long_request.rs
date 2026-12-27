//! The session of a request, as a poll records it once the request has run for long.
use crate::activity::session_context::{MssqlRequestExecution, MssqlSessionContext, MssqlSessionTimeTokens};
use culprit_model::{ActivityKey, Counter, identity::SessionLifecycle};
use culprit_protocol::activity::ActivitySessionContext;

/// `plan` is the handle under which the plan cache has its plan. `held` puts the details into the row of the host.
pub fn session<Details>(
    key: &ActivityKey,
    plan: Option<&str>,
    held: impl FnOnce(MssqlSessionContext) -> Details,
) -> ActivitySessionContext<Details> {
    let native = MssqlSessionContext {
        native_state: "running".into(),
        login_established: true,
        tds_protocol_version: None,
        elapsed_ms: None,
        session_database_id: None,
        session_database_name: None,
        request_database_id: None,
        times: MssqlSessionTimeTokens {
            login_without_offset: key.session.generation.clone(),
            last_request_start_without_offset: None,
            last_request_end_without_offset: None,
        },
        has_current_request: true,
        request_connection_id: None,
        idle_connection: None,
        request: Some(MssqlRequestExecution {
            transaction_id: None,
            nest_level: None,
            statement_handle: None,
            statement_context: None,
            plan_hash: None,
            plan_handle: plan.map(Into::into),
            query_memory: None,
        }),
        transaction: None,
    };
    ActivitySessionContext {
        lifecycle: SessionLifecycle::Running,
        login_age_ms: Some(Counter::new(0)),
        last_request_end_age_ms: None,
        client_library: None,
        client_process_id: None,
        native: Some(Box::new(held(native))),
    }
}
