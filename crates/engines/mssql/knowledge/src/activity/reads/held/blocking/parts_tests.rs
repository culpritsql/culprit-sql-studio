//! A question after the graph costs only its own part. A second time limit ends the questions, and never the answer.
use super::fixture::{asked, locked_object, lookup_of, reader};
use super::metadata_locks::fixture as schema_locks;
use super::*;
use crate::request_work::lock_proof::recorded::{recorded, row};
use crate::row::{NativeRow, Val, replace};
use crate::session::scripted::{Pinned, refusal};
use crate::session::{ReadError, ReadResult};
use culprit_model::ErrorCode;
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_protocol::SourceShutdown;
use std::collections::BTreeMap;

const PROCEDURE: &str = "OBJECT: 5:245575913:0 ";
const LATE: MissingReason = MissingReason::NotInTime;
use schema_locks::TEXTS;
const PROOF: usize = TEXTS + 1;
const OBJECT_NAME: usize = PROOF + 1;
const FIRST_LOCKS: usize = OBJECT_NAME + 1;
const LAST_LOCKS: usize = FIRST_LOCKS + 1;
/// The position of each question among the replies, and the part that depends on it.
const QUESTIONS: [(usize, AnswerPart); 5] = [
    (TEXTS, AnswerPart::Statements),
    (PROOF, AnswerPart::LockTaker),
    (OBJECT_NAME, AnswerPart::ObjectName),
    (FIRST_LOCKS, AnswerPart::Locks),
    (LAST_LOCKS, AnswerPart::Locks),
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
    // The lock belongs to the transaction in which the poll saw the idle session.
    let mut proof = recorded("8v");
    proof["locks"][0]["owner_id"] = "1066".into();
    let named = locked_object(0, "dbo.close_day", None, "P");
    replies.splice(PROOF..PROOF, [Ok(vec![row(0, &proof)]), Ok(vec![named])]);
    (sessions, replies)
}

async fn ask(sessions: &[NativeRow], replies: Vec<ReadResult<Vec<NativeRow>>>) -> (Result<BlockingRead>, u32) {
    let members = asked(sessions.to_vec()).await;
    let lookup = BlockingLookup {
        recorded: members.iter().filter_map(RecordedWork::of).collect(),
        ends: ChainEnd::all_in(&members),
        locks: members.iter().filter_map(WantedName::of).collect(),
        ..lookup_of(sessions[0].clone()).await
    };
    let mut current =
        reader(replies, CollectionBudget::default()).map_fixture_session(|session| session.with_binding(Pinned));
    let read = current.capture_focused_blocking_with_profile(&lookup, None).await;
    if read.is_ok() {
        assert_eq!(current.connection_generation(), Some(1), "one session from the first question to the last");
    }
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
    (read, current.query_count())
}

async fn follow_up(sessions: &[NativeRow], replies: Vec<ReadResult<Vec<NativeRow>>>) -> (BlockingRead, u32) {
    let (read, queries) = ask(sessions, replies).await;
    (read.unwrap(), queries)
}

/// Everything in the answer that belongs to this part. A session whose row shows its text has no answer of its own, so a
/// session is listed only if this part says something about it.
fn what_it_says(read: &BlockingRead, part: AnswerPart) -> String {
    let rows = &read.frame.rows;
    let by_session = |says: fn(&ChainAnswer) -> Option<String>| {
        let said = read.answers.iter().filter_map(|answer| Some((&answer.key, says(answer)?)));
        format!("{:?}", said.collect::<BTreeMap<_, _>>())
    };
    match part {
        AnswerPart::Locks => {
            let resources = rows.iter().map(|row| row.wait.as_ref().map(|wait| &wait.resources));
            format!("{:?}", resources.collect::<Vec<_>>())
        }
        AnswerPart::Statements => {
            let of_rows = rows.iter().map(|row| &row.statement).collect::<Vec<_>>();
            let of_answers = by_session(|answer| {
                let not_asked = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
                let says_it = answer.statement != not_asked || answer.code.is_some();
                says_it.then(|| format!("{:?} {:?}", answer.statement, answer.code))
            });
            format!("{of_rows:?} {of_answers}")
        }
        AnswerPart::LockTaker => by_session(|answer| {
            let says_it = answer.lock.is_some() || answer.held.is_some();
            says_it.then(|| format!("{:?} {:?}", answer.lock, answer.held))
        }),
        AnswerPart::ObjectName => by_session(|answer| answer.waited_for.as_ref().map(|name| format!("{name:?}"))),
        AnswerPart::Progress | AnswerPart::TransactionName | AnswerPart::Transactions => {
            unreachable!("this server is never asked for it")
        }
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
    assert_eq!((whole.missing.len(), queries), (0, 15));
    for (position, part) in QUESTIONS {
        let denied = MissingReason::Refused { code: ErrorCode::PermissionDenied };
        for (error, reason) in [(late(), LATE), (refusal(ErrorCode::PermissionDenied, 300), denied)] {
            let case = format!("question {position}, {reason:?}");
            let (_, mut replies) = everything_arrives();
            replies[position] = Err(error);
            // Without the first list of locks, nobody asks for the second one.
            if part == AnswerPart::Locks {
                // A failed list never returns the trailing source proof.
                replies.truncate(position + 1);
            }
            let (read, queries) = follow_up(&sessions, replies).await;
            assert_eq!(read.missing, [MissingPart { part, reason }], "{case}");
            assert_only_this_part_differs(&read, &whole, part, &case);
            // Nothing follows the last question, so nobody has to know the state of the session.
            let check = u32::from(reason == LATE && part != AnswerPart::Locks);
            assert_eq!(queries, 15 + check - u32::from(position == FIRST_LOCKS), "{case}");
        }
    }
}

/// A caller who has left, a stop that nobody confirmed and an answer that was cut off in the middle leave no session that
/// could take another statement.
#[tokio::test]
async fn any_other_stop_ends_the_question_and_nothing_more_is_sent() {
    let (sessions, _) = everything_arrives();
    for (position, _) in QUESTIONS {
        for stop in [CollectionStop::Cancelled, CollectionStop::CancellationUnconfirmed, CollectionStop::ByteLimit] {
            let (_, mut replies) = everything_arrives();
            replies[position] = Err(ReadError::Stopped(stop));
            let (read, queries) = ask(&sessions, replies).await;
            let error = read.err().unwrap_or_else(|| panic!("question {position} goes on after {stop:?}"));
            assert_eq!(CollectionStop::from_error(&error), stop, "question {position}");
            // Two queries read the sessions, and one reply answers both.
            assert_eq!(queries as usize, position + 2, "{stop:?}");
        }
    }
}

#[tokio::test]
async fn after_the_second_time_limit_nothing_more_is_asked_and_the_graph_stays() {
    let (sessions, mut replies) = everything_arrives();
    (replies[TEXTS], replies[PROOF]) = (Err(late()), Err(late()));
    replies.truncate(OBJECT_NAME);
    let (read, queries) = follow_up(&sessions, replies).await;
    let lost = [AnswerPart::Statements, AnswerPart::LockTaker, AnswerPart::ObjectName, AnswerPart::Locks];
    assert_eq!(read.missing, lost.map(|part| MissingPart { part, reason: LATE }));
    assert_eq!((read.frame.rows.len(), read.request_end), (3, BlockingRequestState::SameStatement));
    assert_eq!(queries, 13, "twelve questions and the one about the open transaction");
}

/// Their list takes longer the more locks the server holds. So it comes last, and its time limit costs nothing else, even if
/// it's the second one.
#[tokio::test]
async fn a_list_of_schema_locks_that_runs_out_of_time_costs_nothing_else_and_isnt_asked_for_again() {
    let (sessions, replies) = everything_arrives();
    let (whole, _) = follow_up(&sessions, replies).await;
    let (_, mut replies) = everything_arrives();
    (replies[TEXTS], replies[FIRST_LOCKS]) = (Err(late()), Err(late()));
    replies.truncate(LAST_LOCKS);
    let (read, queries) = follow_up(&sessions, replies).await;
    let lost = [AnswerPart::Statements, AnswerPart::Locks];
    assert_eq!(read.missing, lost.map(|part| MissingPart { part, reason: LATE }));
    for part in [AnswerPart::LockTaker, AnswerPart::ObjectName] {
        assert_eq!(what_it_says(&read, part), what_it_says(&whole, part));
    }
    assert_eq!(queries, 15, "one list of locks instead of two, and the question about the open transaction");
}

/// The chain is gone by the time of the read, and the texts of what the poll saw take too long. What is left still
/// comes.
#[tokio::test]
async fn a_wait_that_is_over_keeps_the_other_parts_too() {
    let (sessions, mut replies) = everything_arrives();
    let last = replies.drain(PROOF..FIRST_LOCKS).collect::<Vec<_>>();
    let mut replies = super::fixture::replies(vec![], false, false);
    replies.push(Err(late()));
    replies.extend(last);
    let (read, queries) = follow_up(&sessions, replies).await;
    assert_eq!(read.outcome.binding, FocusedRequestBinding::ParticipantMissing);
    assert_eq!(read.missing, [MissingPart { part: AnswerPart::Statements, reason: LATE }]);
    assert!(read.answers.iter().any(|answer| answer.held.is_some() && answer.lock.is_some()));
    assert!(read.answers.iter().any(|answer| answer.waited_for.is_some()));
    assert_eq!(queries, 13);
}
