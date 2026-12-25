use super::*;
use crate::blocking::{
    SeenAt,
    made_up_engine::{Point, idle_session, index, receipt, request, session_owner, waits_on},
    taking_part,
};
use culprit_protocol::CollectionStop;
use std::collections::BTreeMap;

/// One session waits for another one that runs nothing.
fn chain(text: DefinitionPayload) -> DerivedParticipants {
    let blocker: Point = idle_session("51");
    let mut waiter: Point = request("60");
    waits_on(&mut waiter, vec![session_owner(&blocker)]);
    waiter.statement = text;
    let rows = [waiter, blocker];
    let receipts: Vec<_> = rows.iter().map(receipt).collect();
    let receipts: BTreeMap<_, _> = rows.iter().zip(&receipts).map(|(row, one)| (row.key.clone(), one)).collect();
    let (index, at) = (index(&rows), "2026-11-13T11:00:00.1Z");
    let seen = SeenAt { index: &index, receipts: &receipts, at, sees_every_session: true, answers: None };
    taking_part(&seen, &rows[0].key, None).unwrap()
}

fn said(
    taken: &DerivedParticipants,
    analysis: DiagnosticAnalysisStatus,
    issue: Option<DiagnosticAnalysisIssue>,
) -> Option<String> {
    about_missing_texts(taken, analysis, issue.as_ref()).map(|message| message.render())
}

fn stopped(stopped: CollectionStop) -> Option<DiagnosticAnalysisIssue> {
    Some(DiagnosticAnalysisIssue::SourceUnavailable { code: None, stopped: Some(stopped) })
}

#[test]
fn a_text_that_nobody_has_asked_for_yet_is_on_its_way_and_not_unknown() {
    use DiagnosticAnalysisStatus::{Collecting, Deferred, Pending};
    let named = chain(DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected });
    let coming = Some("The SQL of these statements is on its way.".to_owned());
    for (analysis, issue) in [(Deferred, Some(DiagnosticAnalysisIssue::Queued)), (Collecting, None), (Pending, None)] {
        assert_eq!(said(&named, analysis, issue), coming);
    }
}

#[test]
fn a_text_that_was_not_read_says_why() {
    use DiagnosticAnalysisStatus::{Deferred, Unresolved};
    let named = chain(DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected });
    assert_eq!(
        said(&named, Deferred, stopped(CollectionStop::Pressure)).unwrap(),
        "The SQL of these statements wasn't read. The server was too busy for this follow-up, so it wasn't sent. \
         Culprit asks again when the server has room."
    );
    let cut_off = said(&named, Deferred, stopped(CollectionStop::CancellationUnconfirmed)).unwrap();
    assert!(cut_off.contains("the server hasn't confirmed that it stopped"), "{cut_off}");
    let over = said(&named, Unresolved, Some(DiagnosticAnalysisIssue::NativeContextGone)).unwrap();
    assert!(over.starts_with("The SQL of these statements wasn't read. "), "{over}");
    assert_eq!(said(&named, Unresolved, None), None, "nobody knows why, and the incident has no reason to repeat");
}

#[test]
fn an_answer_that_came_speaks_for_itself() {
    let queued = Some(DiagnosticAnalysisIssue::Queued);
    for text in [
        DefinitionPayload::from_redacted_text("UPDATE orders".into()),
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing },
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::BeingChanged },
    ] {
        assert_eq!(said(&chain(text), DiagnosticAnalysisStatus::Deferred, queued.clone()), None);
    }
}
