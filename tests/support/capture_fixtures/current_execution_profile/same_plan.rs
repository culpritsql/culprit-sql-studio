//! Several sessions that run the same statement, each with an incident of its own.
use super::{
    ActivityRequestFocus, DiagnosticEpisode, ExecutionProfileCase, ExecutionProfileFixture, TelemetryRecord,
    basis_with_exchange_wait, current_execution_profile_result, fixture_from_basis,
};
use culprit_core::telemetry::{MssqlAnswer, SessionNativeContext, SourceReadAnswer, SourceReadStageState};
use culprit_mssql::activity::session_context::{MssqlRequestExecution, MssqlSessionContext, MssqlSessionTimeTokens};
use culprit_protocol::activity::ActivitySessionContext;

/// The incident of one session, and what a live plan of its request says. SQL Server names the plan by a hash.
pub fn session_with_plan(session: &str, plan: &str) -> ExecutionProfileFixture {
    let (source, mut records) = basis_with_exchange_wait(None);
    let TelemetryRecord::Activity(actor) = &mut records[0] else { panic!() };
    actor.key.session.id = session.into();
    actor.query_hash = Some("0123456789ABCDEF".into());
    let state = "running";
    let lifecycle = MssqlSessionContext::lifecycle_from_native_state(state);
    let native = MssqlSessionContext {
        native_state: state.into(),
        login_established: true,
        tds_protocol_version: None,
        elapsed_ms: None,
        session_database_id: None,
        session_database_name: None,
        request_database_id: None,
        times: MssqlSessionTimeTokens {
            login_without_offset: actor.key.session.generation.clone(),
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
            plan_hash: Some(plan.into()),
            reserved_memory_bytes: None,
        }),
        transaction: None,
    };
    actor.session_context = Some(Box::new(ActivitySessionContext {
        lifecycle,
        login_age_ms: None,
        last_request_end_age_ms: None,
        client_library: None,
        client_process_id: None,
        native: Some(Box::new(SessionNativeContext::Mssql(native))),
    }));
    assert!(actor.is_valid());
    fixture_from_basis((source, records), |focus, execution| {
        current_execution_profile_result(focus, execution, ExecutionProfileCase::Observed)
    })
}

impl ExecutionProfileFixture {
    /// The incident with its open question.
    pub fn asked(&self) -> DiagnosticEpisode {
        self.episode.enroll_source_read(self.focus.clone()).unwrap()
    }

    /// The incident after its own read.
    pub fn answered(&self) -> DiagnosticEpisode {
        let answer = SourceReadAnswer::Mssql(MssqlAnswer::CurrentExecutionProfile(Box::new(self.answer.clone())));
        let state = SourceReadStageState::Answered { answer: Box::new(answer) };
        let asking = self.asked().transition_source_read(&self.focus, SourceReadStageState::Collecting).unwrap();
        asking.transition_source_read(&self.focus, state).unwrap()
    }

    pub fn request(&self) -> &ActivityRequestFocus {
        &self.focus.execution_prerequisite().unwrap().request
    }
}
