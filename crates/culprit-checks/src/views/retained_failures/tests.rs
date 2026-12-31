use super::*;
use crate::views::activity_fixture;
use culprit_check_kit::sections::failures::{FailureSource, entry};
use culprit_check_kit::test_support::profile::engine;
use culprit_model::{
    SourceId, SourceState,
    i18n::ReportText,
    plan::{
        ActivityClient,
        deadlock::{Deadlock, DeadlockProcess},
    },
    sections::RetainedFailureExplanation,
};

/// A log that kept the last failures, the newest at position 0.
struct Log {
    kept: u32,
    valid: bool,
}

impl NativeFailureBuffer<'static> for Log {
    fn source(&self) -> FailureSource<'static> {
        FailureSource::new("errors", &vec![(); self.kept as usize], None)
    }
    fn is_valid(&self) -> bool {
        self.valid
    }
    fn limitations(&self) -> Vec<ReportText> {
        Vec::new()
    }
    fn entries(&self) -> Vec<RetainedFailureExplanation> {
        let words = |at: u32| {
            [format!("Failure {at}"), "It ran out of memory.".into(), "Look at it.".into()]
                .map(ReportText::display_only)
        };
        (0..self.kept).map(|at| entry(at, words(at).into())).collect()
    }
}

fn at(position: u32) -> RecordedFailure<'static> {
    RecordedFailure { position, ..RecordedFailure::default() }
}

fn report(log: &Log, state: SourceState) -> Result<RetainedFailureReport<()>> {
    let source = SourceOutcome { source: SourceId::parse("errors").unwrap(), state, reason: None };
    explain(log, Some(&source), DiagnosticInputQualification::Qualified { source: () })
}

/// Failures can't come from a source that gave none, and a log that contradicts itself is refused.
#[test]
fn a_log_is_explained_only_when_it_agrees_with_its_read() {
    let accepted = |kept, valid, state| report(&Log { kept, valid }, state).is_ok();
    assert!(accepted(2, true, SourceState::Collected));
    assert!(!accepted(2, false, SourceState::Collected));
    assert!(!accepted(2, true, SourceState::Empty));
    assert!(accepted(0, true, SourceState::Empty));
    assert!(!accepted(0, false, SourceState::Empty));
    let said = |kept| report(&Log { kept, valid: true }, SourceState::Collected).unwrap().summary;
    assert_eq!(said(0), t!("view.native_failures.summary.empty"));
    assert_ne!(said(1), said(0));
    let part = report(&Log { kept: 2, valid: true }, SourceState::Partial).unwrap().summary;
    assert_eq!(part, t!("view.native_failures.summary.part", n = 2, count = "2"));
    assert_ne!(part, said(2));
}

/// The incident takes the words of its own event, and names a statement or a client only when the log had one.
#[test]
fn an_incident_is_told_by_its_own_event() {
    let receipt = || {
        let request = activity_fixture::running("7");
        let source = activity_fixture::source(1);
        activity_fixture::receipts(&source, &[request]).remove(0)
    };
    let told = |failed: RecordedFailure<'_>| {
        let report = report(&Log { kept: 2, valid: true }, SourceState::Collected).unwrap();
        let told = incident(&failed, report, engine(), &receipt()).unwrap();
        (told.victim_summary.map(|summary| summary.render()), told.participants.entries.len())
    };
    assert_eq!(told(at(1)), (Some("Failure 1".into()), 0));
    assert_eq!(told(at(2)), (None, 0), "the log no longer has it");

    let client =
        |application: Option<&str>| ActivityClient { application: application.map(Into::into), user: None, host: None };
    let failed = |statement: DefinitionPayload, client: Option<&ActivityClient>| {
        told(RecordedFailure { statement: Some(&statement), client, ..at(0) }).1
    };
    let sql = || DefinitionPayload::from_redacted_text("SELECT ?".into());
    let none = || DefinitionPayload::from_redacted_text(" ".into());
    assert_eq!(failed(sql(), None), 1);
    assert_eq!(failed(none(), None), 0);
    assert_eq!(failed(none(), Some(&client(Some("billing")))), 1);
    assert_eq!(failed(none(), Some(&client(Some(" ")))), 0);
    assert_eq!(failed(none(), Some(&client(None))), 0);
    assert_eq!(failed(sql(), Some(&client(None))), 1);
}

/// A log names the others of a deadlock by their numbers only. They take part all the same.
#[test]
fn a_failure_that_ended_a_deadlock_names_everybody_in_it() {
    let process =
        |id: &str, victim| DeadlockProcess { id: id.into(), session: Some(id.into()), victim, ..Default::default() };
    let graph = |victims: [bool; 2]| {
        Deadlock::new("log", None, vec![process("61", victims[0]), process("62", victims[1])], vec![])
    };
    let told = |failed: RecordedFailure<'_>| {
        let source = activity_fixture::source(1);
        let receipt = activity_fixture::receipts(&source, &[activity_fixture::running("7")]).remove(0);
        let report = report(&Log { kept: 1, valid: true }, SourceState::Collected).unwrap();
        incident(&failed, report, engine(), &receipt).unwrap().participants
    };
    let ids = |taken: &DerivedParticipants| taken.entries.iter().map(|one| one.id().to_owned()).collect::<Vec<_>>();
    let taken = told(RecordedFailure { deadlock: Some(graph([false, true])), ..at(0) });
    assert_eq!(ids(&taken), ["62", "61"]);
    assert!(told(at(0)).is_empty());

    let sql = DefinitionPayload::from_redacted_text("UPDATE orders SET state = ?".into());
    let client = ActivityClient { application: Some("billing".into()), user: None, host: None };
    let failed =
        |graph| RecordedFailure { statement: Some(&sql), client: Some(&client), deadlock: Some(graph), ..at(0) };
    let taken = told(failed(graph([false, true])));
    assert_eq!(ids(&taken), ["62", "61"], "the failed statement belongs to the victim, and nobody is listed twice");
    assert_eq!(taken.entries[0].statements[0].statement().sql, sql);
    assert_eq!(taken.entries[0].client.as_ref(), Some(&client));
    assert!(taken.entries[1].client.is_none() && taken.entries[1].statements.is_empty());
    // With two victims, the log doesn't say which of them it is about.
    let taken = told(failed(graph([true, true])));
    assert_eq!(taken.entries.len(), 3);
    assert!(taken.entries[2].actor.is_none());
}
