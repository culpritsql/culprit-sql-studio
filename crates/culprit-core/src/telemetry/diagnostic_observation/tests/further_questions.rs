//! An answer can call for another question. Each of these is asked once, and the last answer calls for none, so nobody
//! asks a server in circles about one incident.
use super::{compiler_admission, page_writers, request_memory};
use crate::telemetry::{DiagnosticEpisode, SourceReadFocus, SourceReadQuestion, SourceReadStageState};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{collector_fleet::DiagnosticAnalysisIssue, source_read::MAX_SOURCE_READ_STAGES};

fn next_question(incident: &DiagnosticEpisode) -> Option<SourceReadFocus> {
    SourceReadQuestion::all().find_map(|question| {
        let focus = incident.source_read_focus(question).unwrap()?;
        incident.source_read_needs_admission(&focus).unwrap().then_some(focus)
    })
}

/// Every later read that this incident asks for, one after the other, until none is left.
fn asked_until_the_end(mut incident: DiagnosticEpisode) -> Vec<SourceReadQuestion> {
    let mut asked = Vec::new();
    while let Some(focus) = next_question(&incident) {
        assert!(!asked.contains(&focus.question), "{:?} was asked before", focus.question);
        asked.push(focus.question);
        assert!(asked.len() <= MAX_SOURCE_READ_STAGES);
        let enrolled = incident.enroll_source_read(focus.clone()).unwrap();
        let collecting = enrolled.transition_source_read(&focus, SourceReadStageState::Collecting).unwrap();
        let stopped = SourceReadStageState::Stopped { issue: DiagnosticAnalysisIssue::SourceChanged };
        incident = collecting.transition_source_read(&focus, stopped).unwrap();
    }
    asked
}

#[test]
fn no_answer_of_sql_server_calls_for_a_question_that_was_asked_before() {
    let (page, writers) = page_writers::answered();
    assert!(page.leads_on_from().is_some(), "who writes the page is the next question");
    assert!(writers.leads_on_from().is_none(), "and the last one");
    let memory = request_memory::answered();
    let compiling = compiler_admission::answered();
    for (incident, reads) in [
        (page, vec![]),
        (writers, vec![]),
        (memory, vec![]),
        (compiling, vec![SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory)]),
    ] {
        let id = incident.id.clone();
        assert_eq!(asked_until_the_end(incident), reads, "{id}");
    }
}
