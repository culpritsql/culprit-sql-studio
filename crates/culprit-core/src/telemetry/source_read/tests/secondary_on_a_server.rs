//! Each database of a server has a role of its own. The poll of the whole server names none of them.
use super::relational_input::{Fixture, fixture_polled};
use crate::{
    facts::{EngineFact, MssqlFact},
    telemetry::{
        DiagnosticOriginalRow, IncidentJournal, ReadableSecondaryRecoveryAnswer, SourceReadExecutionScope,
        SourceReadFocus, SourceReadPrerequisite, SourceReadQuestion, TelemetryRecord,
    },
};
use culprit_checks::views::secondary_recovery::answer_reasons;
use culprit_model::coverage::SourceState;
use culprit_protocol::{
    own_followups::{OwnFollowups, RecordedAnswer, RecordedProof},
    secondary_recovery::SecondaryRecovery,
};

const QUESTION: SourceReadQuestion = SourceReadQuestion::ReadableSecondaryRecovery;

fn asked(f: &Fixture) -> Option<SourceReadFocus> {
    SourceReadFocus::from_followup_input(QUESTION, &f.episode, &f.work_source, &f.work_ref, &f.work).unwrap()
}

#[test]
fn the_redo_is_asked_about_once_an_answer_says_that_the_database_of_the_request_takes_no_writes() {
    for (answered, is_asked) in [(Some(false), true), (Some(true), false), (None, false)] {
        let f = fixture_polled(None, answered);
        assert_eq!(f.episode.followup_reference(QUESTION), Some(&f.work_ref));
        assert_eq!(asked(&f).is_some(), is_asked, "{answered:?}");
    }
    // The poll of the database itself has already said it.
    let f = fixture_polled(Some(false), Some(false));
    assert_eq!(f.episode.followup_reference(QUESTION), Some(&f.episode.first));
}

#[test]
fn the_question_about_the_redo_names_the_answer_that_justifies_it() {
    let f = fixture_polled(None, Some(false));
    let focus = asked(&f).unwrap();
    let row = DiagnosticOriginalRow { reference: &f.work_ref, record: &f.work.record };
    assert!(focus.matches_prerequisite_input(&f.basis_source, &f.basis, &f.work_source, &[row]));
    assert!(!focus.matches_prerequisite_input(&f.basis_source, &f.basis, &f.work_source, &[]));
    assert!(f.episode.enroll_source_read(focus.clone()).is_ok());

    let polled = f.basis_source.activity_read_context().unwrap();
    let execution = SourceReadExecutionScope::from_context(QUESTION, &polled).unwrap();
    assert!(matches!(execution, SourceReadExecutionScope::Shared(_)));
    assert!(focus.matches_basis(&f.basis_source, &f.basis, &execution));

    let mut unproven = focus;
    let SourceReadPrerequisite::ObservedReadableSecondaryReader(reader) = &mut unproven.prerequisite else { panic!() };
    reader.seen = None;
    assert!(!unproven.is_valid());
}

/// Otherwise somebody else's answer, or one that was changed later, is the reason for the question.
#[test]
fn only_the_answer_that_led_to_the_question_justifies_it() {
    let f = fixture_polled(None, Some(false));
    let focus = asked(&f).unwrap();
    let SourceReadPrerequisite::ObservedReadableSecondaryReader(reader) = &focus.prerequisite else { panic!() };
    let first = &f.episode.first;

    let led_to_it = |reference, record| {
        let row = DiagnosticOriginalRow { reference, record };
        let (poll, answer) = ((first, &f.basis_source, &f.basis.record), &f.work_source);
        let nominated = <SecondaryRecovery as OwnFollowups<IncidentJournal>>::nominated_by(reader, answer, &row);
        let rows = [DiagnosticOriginalRow { reference, record }];
        let matches = <SecondaryRecovery as OwnFollowups<IncidentJournal>>::matches_input(reader, poll, answer, &rows);
        assert_eq!(matches, nominated);
        matches
    };
    let mut changed = f.work.record.clone();
    let TelemetryRecord::Operational(row) = &mut changed else { panic!() };
    let crate::ObservationBody::Engine(EngineFact::Mssql(MssqlFact::CurrentRequestWork(work))) = &mut row.body else {
        panic!()
    };
    work.work.cpu_ms = Some(1);
    assert!(led_to_it(&f.work_ref, &f.work.record));
    assert!(!led_to_it(first, &f.work.record), "another row");
    assert!(!led_to_it(&f.work_ref, &changed), "not what the server said");

    let mut other = reader.clone();
    other.seen = Some(Box::new(first.clone()));
    let mut unproven = reader.clone();
    unproven.seen = None;
    let belongs =
        |reader| <SecondaryRecovery as OwnFollowups<IncidentJournal>>::fits_incident(reader, first, &f.episode);
    assert!(belongs(reader) && !belongs(&other));
    let justifies = |reader| RecordedProof::<IncidentJournal>::justifies(reader, first, &f.episode.scope.target);
    assert!(justifies(reader) && !justifies(&unproven));
}

#[test]
fn an_answer_about_the_redo_says_whether_the_server_could_give_it() {
    let f = fixture_polled(None, Some(false));
    let polled = f.basis_source.activity_read_context().unwrap();
    for observation in [Some(f.work_ref.clone()), None] {
        let answered = observation.is_some();
        let answer = ReadableSecondaryRecoveryAnswer {
            basis: f.episode.first.clone(),
            basis_context: polled.clone(),
            result: f.work_ref.capture_ref(),
            result_context: polled.clone(),
            source_state: SourceState::Partial,
            gets_restores: None,
            observation,
        };
        let said = RecordedAnswer::<IncidentJournal>::history(&answer);
        assert_eq!(said, answer_reasons(SourceState::Partial, None, answered));
        assert_ne!(said, answer_reasons(SourceState::Partial, None, !answered));
    }
}
