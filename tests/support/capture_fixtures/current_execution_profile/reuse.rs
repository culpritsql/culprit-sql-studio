//! Canonical row constructors over controlled native-shaped originals; no verified handles are made here.
use super::{
    CollectionDescription, ExecutionProfileCase, ExecutionProfileFixture, ExportedRecord, SourceReadExecutionScope,
    SourceReadFocus, SourceReadQuestion, TelemetryRecord, capture, current_execution_profile_fixture,
};
use crate::capture_fixtures::mssql_test_ext::MssqlAnswer;
use culprit_core::telemetry::{SourceReadAnswer, SourceReadStageState};
use culprit_model::plan::digest;
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::DiagnosticEvidenceRef;
use culprit_protocol::collector_fleet::DiagnosticAnalysisIssue;

pub fn current_execution_profile_context_reuse_fixture(case: ExecutionProfileCase) -> ExecutionProfileFixture {
    let fixture = current_execution_profile_fixture(ExecutionProfileCase::Observed);
    let execution = SourceReadExecutionScope::from_context(
        fixture.focus.question,
        &fixture.basis_source.source_read_context().unwrap(),
    )
    .unwrap();
    let (source, rows) =
        super::relational_inputs::current_execution_profile_result_with_input_context(&fixture.focus, &execution, case);
    finish(fixture, source, rows)
}
fn finish(
    mut fixture: ExecutionProfileFixture,
    source: CollectionDescription,
    mut rows: Vec<TelemetryRecord>,
) -> ExecutionProfileFixture {
    let roster = culprit_portable_roster::builtin_roster();
    let retained = SourceReadFocus::from_followup_input(
        SourceReadQuestion::Mssql(MssqlQuestion::RelationalInputContext),
        &fixture.episode,
        &fixture.work_source,
        &fixture.work_ref,
        &fixture.work,
    )
    .unwrap()
    .unwrap();
    let row = ExportedRecord::new_in(
        &source,
        &capture("profile-shared-context", "11"),
        rows.remove(0),
        roster.require(&source.target.engine()).unwrap(),
    )
    .unwrap();
    let reference =
        DiagnosticEvidenceRef::from_export(&source, &digest(b"controlled-profile-shared-context"), &row, 0).unwrap();
    let result = reference.capture_ref();
    let SourceReadAnswer::Mssql(MssqlAnswer::CurrentExecutionProfile(answer)) = fixture
        .focus
        .answer_from_originals(&fixture.basis_source, &fixture.basis, &source, &result, &[(&reference, &row)])
        .unwrap()
    else {
        panic!("expected CurrentExecutionProfile")
    };
    let answer = *answer;
    let episode = fixture
        .episode
        .enroll_source_read(retained.clone())
        .unwrap()
        .transition_source_read(
            &retained,
            SourceReadStageState::Deferred { issue: DiagnosticAnalysisIssue::EvidenceUnavailable },
        )
        .unwrap()
        .enroll_source_read(fixture.focus.clone())
        .unwrap()
        .transition_source_read(&fixture.focus, SourceReadStageState::Collecting)
        .unwrap()
        .transition_source_read(
            &fixture.focus,
            SourceReadStageState::Answered {
                answer: Box::new(SourceReadAnswer::Mssql(MssqlAnswer::CurrentExecutionProfile(Box::new(
                    answer.clone(),
                )))),
            },
        )
        .unwrap();
    fixture.source = source;
    fixture.row = row;
    fixture.reference = reference;
    fixture.capture = result;
    fixture.answer = answer;
    fixture.episode = episode;
    fixture
}
#[cfg(test)]
mod tests;
