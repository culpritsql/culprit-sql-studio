use super::*;
use crate::views::activity_fixture;
use culprit_check_kit::sections::failures::{FailureSource, entry};
use culprit_model::{SourceId, SourceState, i18n::ReportText, sections::RetainedFailureExplanation};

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
}

/// The incident takes the words of its own event, and names a statement or a client only when the log had one.
#[test]
fn an_incident_is_told_by_its_own_event() {
    let receipt = || {
        let request = activity_fixture::running("7");
        let source = activity_fixture::source(1);
        activity_fixture::receipts(&source, &[request]).remove(0)
    };
    let told = |point: FailurePoint<'_>| {
        let report = report(&Log { kept: 2, valid: true }, SourceState::Collected).unwrap();
        let told = point.incident::<(), (), ()>(report, receipt());
        (told.victim_summary.map(|summary| summary.render()), told.candidates.len())
    };
    assert_eq!(told(FailurePoint::without_context(1)), (Some("Failure 1".into()), 0));
    assert_eq!(told(FailurePoint::without_context(2)), (None, 0), "the log no longer has it");

    let client =
        |application: Option<&str>| ActivityClient { application: application.map(Into::into), user: None, host: None };
    let candidates = |statement: DefinitionPayload, client: Option<&ActivityClient>| {
        told(FailurePoint::observed(0, &statement, client)).1
    };
    let sql = || DefinitionPayload::from_redacted_text("SELECT ?".into());
    let none = || DefinitionPayload::from_redacted_text(" ".into());
    assert_eq!(candidates(sql(), None), 1);
    assert_eq!(candidates(none(), None), 0);
    assert_eq!(candidates(none(), Some(&client(Some("billing")))), 1);
    assert_eq!(candidates(none(), Some(&client(Some(" ")))), 0);
    assert_eq!(candidates(none(), Some(&client(None))), 0);
    assert_eq!(candidates(sql(), Some(&client(None))), 1);
}
