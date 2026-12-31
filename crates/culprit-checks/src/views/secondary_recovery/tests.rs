use super::*;
use crate::views::activity_fixture::{Lock, Session, running};
use culprit_protocol::secondary_recovery::{RecoveryReaderEvidence, RecoveryReaderRole};

/// What the reader sees when the replica gave no usable row.
#[test]
fn a_report_says_what_it_could_not_establish() {
    let limits = |state, request_end| {
        let mut report = baseline::<()>(state);
        qualify(&mut report, request_end);
        let said = |key: Message| report.limitations.iter().any(|limit| limit.as_str() == key.render());
        [
            said(message!("view.secondary_recovery.limit.partial")),
            said(message!("view.secondary_recovery.limit.request")),
            said(message!("view.secondary_recovery.limit.owner")),
        ]
    };
    use BlockingRequestState::{NotRead, SameStatement};
    assert_eq!(limits(SourceState::Collected, SameStatement), [false, false, true]);
    assert_eq!(limits(SourceState::Partial, SameStatement), [true, false, true]);
    assert_eq!(limits(SourceState::Unavailable, NotRead), [false, true, true]);
}

/// Nothing is missing from the answer that a database is no secondary, so the report has no limits and asks for no replay.
#[test]
fn a_report_about_a_database_that_is_no_secondary_is_a_whole_answer() {
    let mut report = baseline::<()>(SourceState::NotApplicable);
    assert_eq!(report.summary.as_str(), message!("view.secondary_recovery.no_secondary").render());
    assert!(report.limitations.is_empty());
    qualify(&mut report, BlockingRequestState::SameStatement);
    let told = answer_reasons(SourceState::NotApplicable, false).iter().map(Message::render).collect::<Vec<_>>();
    assert!(told.contains(&report.summary.as_str().to_owned()), "{told:?}");
    assert!(!told.contains(&message!("view.secondary_recovery.unavailable").render()), "{told:?}");
    let unread = answer_reasons(SourceState::Unavailable, false);
    assert!(unread.contains(&message!("view.secondary_recovery.unavailable")));
}

/// A reader named by the server needs the read that saw it. Without either, the report stands alone.
#[test]
fn a_named_reader_needs_the_read_that_saw_it() {
    let told = |readers: Vec<RecoveryReaderEvidence>| {
        let report = ReadableSecondaryRecoveryReport { readers, ..baseline::<()>(SourceState::Collected) };
        incident::<(), Session, Lock>(report, None)
    };
    assert!(told(Vec::new()).unwrap().participants.is_empty());
    let request = running("7");
    let evidence = RecoveryReaderEvidence {
        session: request.key.session,
        observed_from: "2026-10-11T11:59:00Z".into(),
        observed_until: "2026-10-11T12:00:00Z".into(),
        role: RecoveryReaderRole::NativeRedoBlocker,
    };
    assert!(told(vec![evidence]).is_err());
}
