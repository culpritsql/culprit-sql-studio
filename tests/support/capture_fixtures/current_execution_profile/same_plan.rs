//! Several sessions that run the same statement, each with an incident of its own.
use super::{
    ActivityRequestFocus, CollectionDescription, DiagnosticEpisode, ExecutionProfileCase, ExecutionProfileFixture,
    SourceObservation, StateSourceCoverage, TelemetryRecord, basis_with_exchange_wait,
    current_execution_profile_result, fixture_from_basis,
};
use crate::capture_fixtures::activity::running_mssql_session;
use crate::capture_fixtures::mssql_test_ext::MssqlAnswer;
use culprit_core::telemetry::{SourceReadAnswer, SourceReadStageState};
use culprit_mssql::activity::session_context::MssqlRequestExecution;
use culprit_protocol::source_read::AsksAboutRequest;

/// The incident of one session, and what a live plan of its request says. SQL Server names the plan by a hash.
pub fn session_with_plan(session: &str, plan: &str) -> ExecutionProfileFixture {
    fixture_from_basis(poll_of(&[session], plan), |focus, execution| {
        current_execution_profile_result(focus, execution, ExecutionProfileCase::Observed)
    })
}

/// A poll that sees all these sessions at work, each with a request that has run for long.
pub fn poll_of(sessions: &[&str], plan: &str) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut source, records) = basis_with_exchange_wait(None);
    let count = sessions.len() as u32;
    let SourceObservation::Activity { snapshot, .. } = &mut source.observation else { panic!() };
    (snapshot.native_rows, snapshot.observations) = (count, count);
    snapshot.coverage = StateSourceCoverage::collected(source.source.clone(), count);
    let records = sessions.iter().map(|session| at_work(records[0].clone(), session, plan)).collect();
    (source, records)
}

fn at_work(mut record: TelemetryRecord, session: &str, plan: &str) -> TelemetryRecord {
    let TelemetryRecord::Activity(actor) = &mut record else { panic!() };
    actor.key.session.id = session.into();
    actor.query_hash = Some("0123456789ABCDEF".into());
    let request = MssqlRequestExecution {
        transaction_id: None,
        nest_level: None,
        statement_handle: None,
        statement_context: None,
        plan_hash: Some(plan.into()),
        plan_handle: None,
        query_memory: None,
    };
    actor.session_context = Some(Box::new(running_mssql_session(actor, Some(request))));
    assert!(actor.is_valid());
    record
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
        self.focus.asked_request().unwrap()
    }
}
