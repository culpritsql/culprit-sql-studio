use super::*;
use crate::blocking::{
    SeenAt,
    made_up_engine::{
        ENGINE, Point, chain_read, focus_on, idle_session, index, receipt, request, session_owner, waits_for_memory,
        waits_on, with_memory, with_memory_in,
    },
    taking_part,
};
use culprit_model::{
    Counter, ErrorCode, NativeIdentity,
    coverage::{QueryMemoryGap, UnlistedQueryMemory, UnlistedReservations, UnreadAnswer},
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_protocol::{
    ActivityWaitOwner, CollectionStop, UnknownWaitOwner,
    activity::{
        ActivityBlockingFocusResult, ChainAnswer, ChainAnswers, ChainMember, CountedWaiters, LockedObject, NameLookup,
    },
};
use std::{collections::BTreeMap, convert::Infallible};

/// One session waits for another one that runs nothing.
fn chain(text: DefinitionPayload) -> DerivedParticipants {
    waiters([("60", Some(session_owner(&idle_session::<Infallible>("51"))))], text)
}

/// The case about the first of these sessions. Each waits for whoever stands beside it, and 51 runs nothing.
fn waiters<const N: usize>(
    waiting: [(&str, Option<ActivityWaitOwner>); N],
    text: DefinitionPayload,
) -> DerivedParticipants {
    let waiting = waiting.map(|(id, owner)| {
        let mut waiter: Point = request(id);
        waits_on(&mut waiter, owner.into_iter().collect());
        waiter.statement = text.clone();
        waiter
    });
    let rows: Vec<_> = waiting.into_iter().chain([idle_session("51")]).collect();
    let receipts: Vec<_> = rows.iter().map(receipt).collect();
    let receipts: BTreeMap<_, _> = rows.iter().zip(&receipts).map(|(row, one)| (row.key.clone(), one)).collect();
    let index = index(&rows);
    let seen = SeenAt::new(&index, &receipts, "2026-11-13T11:00:00.1Z", true);
    taking_part(&seen, &rows[0].key, None, &ENGINE).unwrap()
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

#[test]
fn a_case_says_that_the_server_hides_the_transactions_if_somebody_in_it_has_one_open() {
    let text = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
    let mut taken = chain(text);
    let shown = StateSourceCoverage::collected("sessions".into(), 2);
    let refused = UnreadAnswer::because_of(&culprit_model::Error::new(ErrorCode::PermissionDenied, "fixture denied"));
    let hidden = shown.clone().with_unread_transactions(Some(refused));
    let open = |count| Some(DerivedTransaction { open_count: Some(count), ..Default::default() });
    for (count, coverage, says_it) in [(1, &hidden, true), (0, &hidden, false), (1, &shown, false)] {
        for seen in taken.entries.iter_mut().flat_map(|one| &mut one.sightings) {
            seen.transaction = open(count);
        }
        let said = about_poll(&taken, coverage).iter().map(|message| message.render()).collect::<Vec<_>>();
        assert_eq!(said.len(), usize::from(says_it), "{count}: {said:?}");
        assert!(said.iter().all(|said| said.contains("which transactions the sessions have open")));
    }
}

#[test]
fn a_case_says_that_nobody_was_asked_who_blocks_whom_and_until_when() {
    let missing = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
    let taken = waiters([("60", None)], missing.clone());
    let poll = StateSourceCoverage::collected("sessions".into(), 2);
    let after = Box::new(UnreadAnswer::Stopped(CollectionStop::TimedOut));
    let until = culprit_model::UtcInstant::parse("2026-01-17T10:06:00Z").unwrap();
    let resting = poll.clone().with_unread_blockers(Some(UnreadAnswer::Rests { after, until }));
    let [said] = about_poll(&taken, &resting).try_into().unwrap();
    let said = said.render();
    assert!(said.contains("it isn't known for whom") && said.contains("from 2026-01-17T10:06:00Z on"), "{said}");
    assert_eq!(about_poll(&taken, &poll), []);

    // The poll didn't say of this one whether it waits. What it has or who stands behind it can show that it may.
    let nobody_behind = None;
    let somebody_behind = Some(CountedWaiters { at_least: 1, longest_ms: None });
    for (has_wait, waiters, says_it) in
        [(true, nobody_behind, true), (false, somebody_behind, true), (false, nobody_behind, false)]
    {
        let mut unsaid = taken.clone();
        for seen in unsaid.entries.iter_mut().flat_map(|one| &mut one.sightings) {
            (seen.waited, seen.waiters) = (None, waiters);
            seen.wait.take_if(|_| !has_wait);
        }
        assert_eq!(about_poll(&unsaid, &resting).len(), usize::from(says_it), "{has_wait} {waiters:?}");
    }

    // What wasn't read is about the sessions of another case.
    assert_eq!(about_poll(&chain(missing.clone()), &resting), []);
    // Whoever is in front waits as well, and nobody knows for whom.
    let nobody = ActivityWaitOwner::Unknown { native_id: "a table".into(), reason: UnknownWaitOwner::Other };
    let in_front = session_owner(&request::<Infallible>("61"));
    let unclear = waiters([("60", Some(in_front)), ("61", Some(nobody))], missing);
    assert_eq!(about_poll(&unclear, &resting).len(), 1);
}

fn gaps(missing: Vec<MissingPart>, left_out: u32) -> Vec<String> {
    let named = chain(DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected });
    let answers = ActivityBlockingFocusResult {
        chain: ChainAnswers { missing, left_out, ..Default::default() },
        ..focus_on(&request("60"))
    };
    let issue = stopped(CollectionStop::TimedOut);
    let capture = receipt(&request("60")).capture_ref();
    let reads = [chain_read(&answers, &[], &capture)];
    about_gaps(&named, DiagnosticAnalysisStatus::Partial, issue.as_ref(), reads.as_slice().into())
        .iter()
        .map(Message::render)
        .collect()
}

#[test]
fn each_part_that_did_not_come_has_its_reason_and_the_texts_are_not_missed_twice() {
    let part = |part, reason| MissingPart { part, reason };
    let refused = |code| MissingReason::Refused { code };
    let said = gaps(
        vec![
            part(AnswerPart::Statements, MissingReason::NotInTime),
            part(AnswerPart::LockTaker, refused(ErrorCode::PermissionDenied)),
            part(AnswerPart::ObjectName, refused(ErrorCode::QueryFailed)),
            part(AnswerPart::Progress, MissingReason::NotInTime),
        ],
        2,
    );
    assert_eq!(
        said,
        [
            "More sessions took part than one question can ask about. Sessions left out: 2.",
            "Culprit's question about the SQL of these statements ran out of time.",
            "The server doesn't let Culprit's login see which statement took the lock.",
            "The server refused Culprit's question about the name of what was locked.",
            "Culprit's question about the progress of the maintenance that waits here ran out of time.",
        ]
    );
    let cut = MissingReason::CutList { listed: 364, waiting: 1_002 };
    let said = gaps(vec![part(AnswerPart::Statements, MissingReason::NotInTime), part(AnswerPart::Locks, cut)], 0);
    let list = "The server left out a part of its list of the open transactions, because there is a limit to its size. It has 364 of at least 1.0K that wait for a row.";
    assert_eq!(said[1], format!("{list} So who has the lock can be missing here."));
    let said =
        gaps(vec![part(AnswerPart::Statements, MissingReason::NotInTime), part(AnswerPart::Transactions, cut)], 0);
    let times = "So the time since when a session waits or its transaction is open can be missing here.";
    assert_eq!(said[1], format!("{list} {times}"));
    let queue = MissingReason::LongQueue { waiting: 1_002 };
    let said = gaps(vec![part(AnswerPart::Statements, MissingReason::NotInTime), part(AnswerPart::Locks, queue)], 0);
    let long = "1.0K sessions wait for a row at the same time. With so many, this server lets nobody change a row while it makes its list of the open transactions, so Culprit didn't ask for it.";
    assert_eq!(said[1], format!("{long} Who has the lock is unknown here."));
    let said =
        gaps(vec![part(AnswerPart::Statements, MissingReason::NotInTime), part(AnswerPart::Transactions, queue)], 0);
    assert_eq!(said[1], format!("{long} {times}"));
    let said = gaps(vec![part(AnswerPart::Locks, MissingReason::NotInTime)], 0);
    let [texts, locks] = said.as_slice() else { panic!("{said:?}") };
    assert_eq!(
        texts,
        "The SQL of these statements wasn't read. This follow-up ran out of time before it had everything."
    );
    assert_eq!(locks, "Culprit's question about the locks of these sessions ran out of time.");
    assert_eq!(
        gaps(vec![part(AnswerPart::Statements, MissingReason::LimitReached)], 0),
        [
            "Culprit didn't ask about the SQL of these statements, because it had sent as many queries as one question may."
        ]
    );
}

#[test]
fn a_locked_object_without_a_name_says_how_a_person_finds_it() {
    let [blocker, waiter]: [Point; 2] = [idle_session("51"), request("60")];
    let about = |row: &Point| ChainAnswer::about(&ChainMember::of(row));
    let mut read = focus_on(&waiter);
    read.chain.answers = vec![about(&blocker), about(&waiter)];
    let nothing = read.clone();
    let lookup = NameLookup { command: "NAME OF 7".into(), permission: "SEE NAMES".into() };
    read.chain.answers[1].object_lookup = Some(lookup);
    let mut named = nothing.clone();
    named.chain.answers[1].waited_for = Some(LockedObject {
        resource: ObservedWaitResource { kind: WaitResourceKind::DataLock, native: NativeIdentity::new("7") },
        name: "shop.orders".into(),
        index: None,
        kind: None,
        seen_at: "2026-11-13T11:00:02Z".into(),
    });
    let capture = receipt(&waiter).capture_ref();
    let said = |results: &[&ActivityBlockingFocusResult<Point>]| {
        let reads: Vec<_> = results.iter().map(|result| chain_read(result, &[], &capture)).collect();
        about_unnamed_object(reads.as_slice().into()).map(|message| message.render())
    };
    assert_eq!(said(&[&nothing]), None);
    assert_eq!(
        said(&[&read]).unwrap(),
        "The name of the object that session 60 waited for wasn't read. \
         NAME OF 7 shows it to a login with the right SEE NAMES."
    );
    assert_eq!(said(&[&read, &named]), None, "a later answer had the name");
}

#[test]
fn a_live_view_says_what_did_not_come_after_its_other_notes() {
    let note = || vec![ReportText::from(message!("view.blocking.texts.coming"))];
    let locks = MissingPart { part: AnswerPart::Locks, reason: MissingReason::NotInTime };
    let said = with_missing_parts(note(), &[locks]);
    let said: Vec<_> = said.iter().map(|note| note.as_str()).collect();
    assert_eq!(said[1..], ["Culprit's question about the locks of these sessions ran out of time."]);
    assert_eq!(with_missing_parts(note(), &[]).len(), 1);
}

#[test]
fn an_incident_about_memory_says_whom_the_poll_could_not_show() {
    let said = |rows: &[Point], gap: Option<&QueryMemoryGap>| {
        let (index, receipts) = (index(rows), BTreeMap::new());
        let seen = SeenAt { query_memory: gap, ..SeenAt::new(&index, &receipts, "2026-11-13T11:00:00.1Z", true) };
        about_query_memory(&seen, &rows[0].key).map(|message| message.render())
    };
    let refused = UnreadAnswer::because_of(&culprit_model::Error::new(ErrorCode::PermissionDenied, "fixture denied"));
    let refused = QueryMemoryGap::Unread(refused);
    let unlisted = UnlistedReservations::of(&NativeIdentity::new("large"), [300, 200].map(Counter::new));
    let unlisted = UnlistedQueryMemory {
        counted: vec![unlisted.unwrap()],
        at_least: false,
        others_are_hidden: false,
        unread_queues: None,
    };
    let unlisted = unlisted.gap().unwrap();

    let shown = [waits_for_memory("60"), with_memory(request("61"), 512)];
    assert_eq!(said(&shown, None), None, "everybody is listed");
    assert!(said(&shown, Some(&unlisted)).unwrap().contains("2 requests that aren't listed had"));
    let unnamed = |point| with_memory_in(point, None, 0);
    let without_queue = [unnamed(waits_for_memory("60")), with_memory_in(request("61"), None, 512)];
    assert!(
        said(&without_queue, Some(&refused))
            .unwrap()
            .contains("in which queue each request had memory for its queries")
    );
    assert!(said(&without_queue, None).unwrap().contains("The server has more than one queue for it"));
    // A wait for something else has nothing to do with memory, and an engine that never names it can't lack it.
    assert_eq!(said(&[request("60"), with_memory(request("61"), 512)], Some(&unlisted)), None);
    let mut never_told: Point = waits_for_memory("60");
    never_told.session_context = None;
    assert_eq!(said(&[never_told], None), None);
}
