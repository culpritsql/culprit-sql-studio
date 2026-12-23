use super::*;
use crate::views::activity_fixture::{Lock, Session, running};
use culprit_protocol::secondary_recovery::RecoveryReaderEvidence;

#[derive(Clone, serde::Serialize)]
struct NoCachedStatement;

impl CachedStatementEvidence for NoCachedStatement {
    fn is_valid_statement(&self) -> bool {
        true
    }
}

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

/// A reader named by the server needs the read that saw it. Without either, the report stands alone.
#[test]
fn a_named_reader_needs_the_read_that_saw_it() {
    let told = |readers: Vec<RecoveryReaderEvidence>| {
        let report = ReadableSecondaryRecoveryReport { readers, ..baseline::<()>(SourceState::Collected) };
        incident::<(), Session, Lock, NoCachedStatement>(report, None)
    };
    assert!(told(Vec::new()).unwrap().culprits.is_empty());
    let request = running("7");
    let evidence = RecoveryReaderEvidence {
        session: request.key.session,
        observed_from: "2026-10-11T11:59:00Z".into(),
        observed_until: "2026-10-11T12:00:00Z".into(),
        role: RecoveryReaderRole::NativeRedoBlocker,
    };
    assert!(told(vec![evidence]).is_err());
}
