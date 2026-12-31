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

/// Nothing is missing from the answer that a database is in no group, so the report has no limits. Whether it's a standby is
/// open, and then a reader does hold up the next restore.
#[test]
fn a_report_about_a_database_in_no_group_says_what_waits_if_it_is_a_standby() {
    let mut report = baseline::<()>(SourceState::NotApplicable);
    assert!(report.limitations.is_empty());
    qualify(&mut report, BlockingRequestState::SameStatement);
    let summary = "The database takes no writes and belongs to no availability group. If it's a log shipping standby, its next \
                   restore waits for this request.";
    assert_eq!(report.summary.as_str(), summary);
    assert_eq!(report.investigation.as_str(), "If it isn't a standby, look for another cause.");
}

/// The incident says the same as the report, and only about such a database.
#[test]
fn the_reasons_of_an_incident_never_say_that_nothing_waits_for_its_request() {
    let expected = [
        message!("view.secondary_recovery.question"),
        message!("view.secondary_recovery.in_no_group"),
        message!("view.secondary_recovery.in_no_group_action"),
    ];
    assert_eq!(answer_reasons(SourceState::NotApplicable, false), expected);
    let unread = answer_reasons(SourceState::Unavailable, false);
    assert!(unread.contains(&message!("view.secondary_recovery.unavailable")));
    assert!(!unread.contains(&message!("view.secondary_recovery.in_no_group")));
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
