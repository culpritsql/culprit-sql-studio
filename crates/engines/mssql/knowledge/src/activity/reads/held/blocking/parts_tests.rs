//! A question after the graph costs only its own part. A second time limit ends the questions, and never the answer.
use super::fixture::{asked, lookup_of, reader};
use super::metadata_locks::fixture as schema_locks;
use super::*;
use crate::request_work::lock_proof::tests::{recorded, row};
use crate::row::{NativeRow, Val, replace};
use crate::session::scripted::{Pinned, refusal};
use crate::session::{ReadError, ReadResult};
use culprit_model::ErrorCode;
use culprit_protocol::SourceShutdown;

const PROCEDURE: &str = "OBJECT: 5:245575913:0 ";
const LATE: MissingReason = MissingReason::NotInTime;
/// The position of each question among the replies, and the part that depends on it.
const QUESTIONS: [(usize, AnswerPart); 5] = [
    (4, AnswerPart::Locks),
    (5, AnswerPart::Locks),
    (10, AnswerPart::Statements),
    (11, AnswerPart::LockTaker),
    (12, AnswerPart::ObjectName),
];

fn late() -> ReadError {
    ReadError::Stopped(CollectionStop::TimedOut)
}

/// A procedure that is being changed blocks two sessions, and every part of the answer arrives.
fn everything_arrives() -> (Vec<NativeRow>, Vec<ReadResult<Vec<NativeRow>>>) {
    let mut sessions = schema_locks::actors();
    sessions[1] = replace(&sessions[1], &[("wait_resource", Val::Text(PROCEDURE.into()))]);
    let locks = || schema_locks::endpoint(schema_locks::entries());
    let mut replies = schema_locks::replies(locks(), locks());
    replies.push(Ok(vec![row(0, &recorded("8v"))]));
    replies.push(Ok(vec![NativeRow::of(&[
        ("ordinal", Val::Int(0)),
        ("name", Val::Text("dbo.close_day".into())),
        ("index_name", Val::Null),
        ("type", Val::Text("P".into())),
        ("read_at", Val::Text("2026-11-13T11:00:02.1234567Z".into())),
    ])]));
    (sessions, replies)
}

async fn follow_up(sessions: &[NativeRow], replies: Vec<ReadResult<Vec<NativeRow>>>) -> (BlockingRead, u32) {
    let members = asked(sessions.to_vec()).await;
    let lookup = BlockingLookup {
        recorded: members.iter().filter_map(RecordedWork::of).collect(),
        ends: ChainEnd::all_in(&members),
        locks: members.iter().filter_map(WantedName::of).collect(),
        ..lookup_of(sessions[0].clone()).await
    };
    let mut current =
        reader(replies, CollectionBudget::default()).map_fixture_session(|session| session.with_binding(Pinned));
    let read = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
    assert_eq!(current.connection_generation(), Some(1), "one session from the first question to the last");
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
    (read, current.query_count())
}

/// Everything in the answer that belongs to this part.
fn what_it_says(read: &BlockingRead, part: AnswerPart) -> String {
    let rows = &read.frame.rows;
    let answers = &read.answers;
    match part {
        AnswerPart::Locks => {
            let resources = rows.iter().map(|row| row.wait.as_ref().map(|wait| &wait.resources));
            format!("{:?}", resources.collect::<Vec<_>>())
        }
        AnswerPart::Statements => {
            let of_rows = rows.iter().map(|row| &row.statement).collect::<Vec<_>>();
            format!("{of_rows:?} {:?}", answers.iter().map(|one| (&one.statement, &one.code)).collect::<Vec<_>>())
        }
        AnswerPart::LockTaker => {
            format!("{:?}", answers.iter().map(|one| (&one.lock, &one.held)).collect::<Vec<_>>())
        }
        AnswerPart::ObjectName => format!("{:?}", answers.iter().map(|one| &one.waited_for).collect::<Vec<_>>()),
    }
}

fn assert_only_this_part_differs(read: &BlockingRead, whole: &BlockingRead, part: AnswerPart, case: &str) {
    let chain = |read: &BlockingRead| (read.outcome.binding, read.outcome.membership, read.closure.clone());
    assert_eq!(chain(read), chain(whole), "{case}");
    assert_eq!(read.request_end, BlockingRequestState::SameStatement, "{case}");
    let who = |read: &BlockingRead| {
        let owners = |row: &crate::activity::MssqlActivityPoint| row.wait.as_ref().map(|wait| wait.owners.clone());
        read.frame.rows.iter().map(|row| (row.key.clone(), owners(row))).collect::<Vec<_>>()
    };
    assert_eq!(who(read), who(whole), "who waits for whom doesn't depend on it: {case}");
    for (_, other) in QUESTIONS {
        // The names of the sessions stay, only what the lost part says about them is gone.
        let same = what_it_says(read, other) == what_it_says(whole, other);
        assert_eq!(same, other != part, "{other:?} in {case}");
    }
}

#[tokio::test]
async fn a_question_that_runs_out_of_time_or_is_refused_costs_only_its_own_part() {
    let (sessions, replies) = everything_arrives();
    let (whole, queries) = follow_up(&sessions, replies).await;
    assert_eq!((whole.closure.status, whole.frame.rows.len()), (BlockingClosureStatus::Observed, 3));
    assert_eq!((whole.missing.len(), queries), (0, 13));
    for (position, part) in QUESTIONS {
        let denied = MissingReason::Refused { code: ErrorCode::PermissionDenied };
        for (error, reason) in [(late(), LATE), (refusal(ErrorCode::PermissionDenied, 300), denied)] {
            let case = format!("question {position}, {reason:?}");
            let (_, mut replies) = everything_arrives();
            replies[position] = Err(error);
            // Without the first list of locks, nobody asks for the second one.
            if position == 4 {
                drop(replies.remove(5));
            }
            let (read, queries) = follow_up(&sessions, replies).await;
            assert_eq!(read.missing, [MissingPart { part, reason }], "{case}");
            assert_only_this_part_differs(&read, &whole, part, &case);
            // Nothing follows the last question, so nobody has to know the state of the session.
            let check = u32::from(reason == LATE && position != 12);
            assert_eq!(queries, 13 + check - u32::from(position == 4), "{case}");
        }
    }
}

#[tokio::test]
async fn after_the_second_time_limit_nothing_more_is_asked_and_the_graph_stays() {
    let (sessions, replies) = everything_arrives();
    let (whole, _) = follow_up(&sessions, replies).await;
    let (_, mut replies) = everything_arrives();
    (replies[10], replies[11]) = (Err(late()), Err(late()));
    replies.truncate(12);
    let (read, queries) = follow_up(&sessions, replies).await;
    let lost = [AnswerPart::Statements, AnswerPart::LockTaker, AnswerPart::ObjectName];
    assert_eq!(read.missing, lost.map(|part| MissingPart { part, reason: LATE }));
    assert_eq!(what_it_says(&read, AnswerPart::Locks), what_it_says(&whole, AnswerPart::Locks));
    assert_eq!((read.frame.rows.len(), read.request_end), (3, BlockingRequestState::SameStatement));
    assert_eq!(queries, 13, "twelve questions and the one about the open transaction");
}

/// The chain is gone by the time of the read, and the texts of what the poll saw take too long. What is left still
/// comes.
#[tokio::test]
async fn a_wait_that_is_over_keeps_the_other_parts_too() {
    let (sessions, mut replies) = everything_arrives();
    let last = replies.split_off(11);
    let mut replies = super::fixture::replies(vec![], false, false);
    replies.push(Err(late()));
    replies.extend(last);
    let (read, queries) = follow_up(&sessions, replies).await;
    assert_eq!(read.outcome.binding, FocusedRequestBinding::ParticipantMissing);
    assert_eq!(read.missing, [MissingPart { part: AnswerPart::Statements, reason: LATE }]);
    assert!(read.answers.iter().any(|answer| answer.held.is_some() && answer.lock.is_some()));
    assert!(read.answers.iter().any(|answer| answer.waited_for.is_some()));
    assert_eq!(queries, 11);
}
