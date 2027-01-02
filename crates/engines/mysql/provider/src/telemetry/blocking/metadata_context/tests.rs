use super::*;
use crate::native::activity::test_support as actor;
use crate::native::locks::metadata_context::tests::{endpoint, ticket};
use crate::read::test_support::Read;
use crate::telemetry::blocking::tests::{
    Fixture, gate, holder, member, metadata_request_on as request, observe_blocking, reader as blocking_reader,
};
#[cfg(test)]
use crate::telemetry::{activity::tests::GRANTS, blocking::tests::behind_an_alter};
#[cfg(feature = "native-test-support")]
use culprit_mysql_knowledge::{activity::MysqlActivityPoint, blocking_capture::BlockingCapture};
#[cfg(feature = "native-test-support")]
use culprit_protocol::activity::ActivityFrame;

fn current_rows(at: &str) -> Vec<Rec> {
    vec![crate::telemetry::blocking::tests::waiter(at, true), holder(at, 102), gate(at)]
}
fn reader(request: &Fixture, version: &str) -> Reader<Read> {
    let mut reader = blocking_reader(request);
    reader.io.replies.insert(8, Ok(endpoint("2020-01-01T06:00:01.150000Z")));
    reader.io.replies.insert(12, Ok(endpoint("2020-01-01T06:00:01.250000Z")));
    reader.io.replies[9] = Ok(current_rows("2020-01-01T06:00:01.200000Z"));
    reader.io.replies[13] = Ok(current_rows("2020-01-01T06:00:01.300000Z"));
    let alter = actor::text(3, 3, "ALTER TABLE shop.items ADD COLUMN owned_value INT NULL");
    reader.io.replies[16].as_mut().unwrap().push(alter);
    for index in [0, 14] {
        let row = reader.io.replies[index].as_mut().unwrap().remove(0);
        reader.io.replies[index] = Ok(vec![row.with_fields(&[("version", version.into())])]);
    }
    for index in [1, 15] {
        let row = reader.io.replies[index].as_mut().unwrap().remove(0);
        reader.io.replies[index] = Ok(vec![row.with_fields(&[("native_member", member(version).into())])]);
    }
    reader.io = reader.io.with_query_budget(METADATA_MAX_QUERIES, 7);
    reader
}
#[cfg(test)]
#[tokio::test]
async fn deep_both_flavor_frame_pays_thirty_six_phases_and_never_invents_a_pending_edge() {
    for version in ["8.4.6", "11.8.9-MariaDB-ubu2404"] {
        let request = request(version).await;
        let mut reader = reader(&request, version);
        let observed = observe_blocking(&mut reader).await.unwrap();
        assert_eq!(reader.query_count(), 36);
        assert_eq!(reader.io.queries.len(), 17);
        assert_eq!(observed.frame.rows.len(), 3);
        assert_eq!(observed.closure.max_participants, request.budget.max_snapshot_rows);
        assert_eq!(
            observed.frame.snapshot.coverage.source,
            culprit_mysql_knowledge::source_question::MYSQL_METADATA_LOCK_CONTEXT_SOURCE
        );
        assert_eq!(observed.frame.snapshot.epoch.as_deref(), observed.frame.context.partition.native_epoch());
        assert!(!observed.frame.snapshot.coverage.complete_scope);
        let root = observed.frame.rows.iter().find(|actor| actor.key.session.id == "1").unwrap();
        assert!(
            root.statement.is_available(),
            "the narrower cohort SQL cap cannot erase the independently retained root payload"
        );
        for index in [8, 12] {
            assert_eq!(reader.io.queries[index].1, vec![Value::UInt(101), Value::from("shop")]);
            assert_eq!(reader.io.queries[index].2, 65);
        }
        assert_eq!(reader.io.queries[9].1, vec![Value::UInt(1), Value::UInt(2), Value::UInt(3)]);
        assert_eq!(reader.io.queries[16].1[1..], vec![Value::UInt(102), Value::UInt(103)]);
        let next = observed.frame.rows.iter().find(|actor| actor.key.session.id == "3").unwrap();
        assert!(next.statement.is_available(), "it waits for the same table");

        assert!(reader.verify().await.unwrap());
        assert_eq!(reader.query_count(), 36);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
#[cfg(test)]
#[tokio::test]
async fn a_queue_in_front_of_the_request_costs_four_more_queries() {
    let request = request("8.4.6").await;
    let mut reader = reader(&request, "8.4.6");
    behind_an_alter(&mut reader, [7, 11]);
    let observed = observe_blocking(&mut reader).await.unwrap();
    assert_eq!(observed.closure.status, BlockingClosureStatus::Observed);
    assert_eq!((reader.query_count(), METADATA_MAX_QUERIES), (40, 52));
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
/// Whoever has the lock is named all the same, and the answer says that somebody else can be in the way too.
#[cfg(test)]
#[tokio::test]
async fn one_unreadable_ticket_leaves_the_others_and_is_said() {
    use culprit_protocol::activity::{AnswerPart, MissingPart, MissingReason};

    let request = request("8.4.6").await;
    for unreadable in [false, true] {
        let mut reader = reader(&request, "8.4.6");
        if unreadable {
            let odd = ticket(4, 4, "", "GRANTED");
            for index in [8, 12] {
                reader.io.replies[index].as_mut().unwrap().push(odd.with_fields(&[]));
            }
        }
        let observed = observe_blocking(&mut reader).await.unwrap();
        let named: Vec<_> = observed.frame.rows.iter().map(|row| row.key.session.id.as_str()).collect();
        assert!(["1", "2", "3"].iter().all(|id| named.contains(id)), "{named:?}");
        assert_eq!(observed.frame.snapshot.coverage.stopped, None, "no limit cut it");
        let said = MissingPart { part: AnswerPart::Locks, reason: MissingReason::UnclearLock };
        assert_eq!(observed.missing, if unreadable { vec![said] } else { vec![] });
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
#[cfg(test)]
#[tokio::test]
async fn unknown_event_changed_ticket_ended_request_prefix_and_conversion_preserve_context_without_a_sandwich() {
    for defect in ["event", "ticket", "ended", "prefix", "convert", "resource"] {
        let request = request("8.4.6").await;
        let mut reader = reader(&request, "8.4.6");
        damage_custody_fixture(&mut reader, defect);
        let observed = observe_blocking(&mut reader).await.unwrap();
        assert!(observed.frame.context.has_qualified_local_owner(), "{defect}");
        assert!(!observed.frame.rows.is_empty(), "{defect} still carries the admitted context");
        assert_eq!(reader.query_count(), 36);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
#[cfg(test)]
#[tokio::test]
async fn stricter_query_rows_and_final_native_owner_cannot_be_repaired_by_the_deep_profile() {
    // The texts take the last two of 36. Without room for them it still answers, but never without the closing bound.
    for (limit, is_refused) in [(34, false), (33, true)] {
        let mut request = request("8.4.6").await;
        request.budget.max_queries = limit;
        let mut reader = reader(&request, "8.4.6");
        reader.io = reader.io.with_query_budget(limit, 7);
        let stopped = reader.observe().await.err().map(|error| CollectionStop::from_error(&error));
        assert_eq!(stopped, is_refused.then_some(CollectionStop::QueryLimit), "{limit}");
        assert_eq!((reader.verified.is_none(), reader.query_count()), (is_refused, limit));
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
    for defect in ["member", "role", "process", "transport", "permission", "rows"] {
        let mut request = request("8.4.6").await;
        if defect == "rows" {
            request.budget.max_snapshot_rows = 1;
        }
        let mut reader = reader(&request, "8.4.6");
        let (index, field, value) = match defect {
            "member" => (15, "native_member", Value::from("f54a461c-0001-4000-8000-000000000002")),
            "role" => (14, "read_only", Value::UInt(1)),
            "process" => (15, "uptime", Value::UInt(999)),
            _ => (0, "version", Value::from("8.4.6")),
        };
        if defect == "permission" {
            reader.io.replies[GRANTS] = Ok(culprit_mysql_knowledge::grants::test_support::answer("SELECT"));
        } else if defect == "transport" {
            reader.io.change_generation_after = Some(9);
        } else if defect != "rows" {
            let row = reader.io.replies[index].as_mut().unwrap()[0].with_fields(&[]);
            reader.io.replies[index] = Ok(vec![row.with_fields(&[(field, value)])]);
        }
        assert!(reader.observe().await.is_err(), "{defect}");
        assert!(reader.verified.is_none());
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
#[cfg(test)]
#[tokio::test]
async fn every_deep_phase_stops_on_the_original_failure_and_never_dispatches_after_retirement() {
    for index in 0..16 {
        for stop in [CollectionStop::Cancelled, CollectionStop::TimedOut, CollectionStop::CancellationUnconfirmed] {
            if (index, stop) == (GRANTS, CollectionStop::TimedOut) {
                continue;
            }
            let request = request("8.4.6").await;
            let mut reader = reader(&request, "8.4.6");
            reader.io.replies[index] = Err(stop.error());
            reader.io.change_generation_after = Some(index + 1);
            reader.io.shutdown = Some(SourceShutdown::Unconfirmed);
            assert_eq!(CollectionStop::from_error(&reader.observe().await.err().unwrap()), stop, "{index}");
            assert_eq!(reader.io.queries.len(), index + 1);
            assert!(reader.verified.is_none());
            let paid = reader.query_count();
            assert_eq!(reader.close().await, SourceShutdown::Unconfirmed);
            assert_eq!(reader.io.closed, 1);
            assert_eq!(reader.query_count(), paid);
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn the_last_statement_of_an_idle_session_is_never_what_it_runs() {
    let request = request("8.4.6").await;
    let mut reader = reader(&request, "8.4.6");
    let result = observe_blocking(&mut reader).await.unwrap();
    let holder = result.frame.rows.iter().find(|actor| actor.key.session.id == "2").unwrap();
    assert!(holder.idle && holder.key.request.is_none() && holder.statement_identity.is_none());
    assert!(!holder.statement.is_available() && holder.previous.is_some());
    assert_eq!(reader.query_count(), 36);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[cfg(test)]
#[tokio::test]
async fn a_wait_for_a_table_that_ends_at_any_moment_of_the_question_is_an_answer_and_no_failure() {
    use crate::telemetry::blocking::tests::Victim;
    for course @ [root, first, last] in Victim::courses() {
        let request = request("8.4.6").await;
        let mut reader = reader(&request, "8.4.6");
        reader.io.replies[5] = Ok(root.row("2020-01-01T06:00:01.100000Z").into_iter().collect());
        for (edges, sessions, victim, at) in
            [(7, 9, first, "2020-01-01T06:00:01.200000Z"), (11, 13, last, "2020-01-01T06:00:01.300000Z")]
        {
            if victim != Victim::Waits {
                reader.io.replies[edges] = Ok(vec![]);
            }
            reader.io.replies[sessions] = Ok(victim.row(at).into_iter().chain([holder(at, 102), gate(at)]).collect());
        }
        if root.state() != BlockingRequestState::SameStatement {
            reader.io.replies.drain(6..14);
        }
        let answer = observe_blocking(&mut reader).await.unwrap_or_else(|error| panic!("{course:?}: {error:?}"));
        Victim::assert_answer(course, &answer);
        for other in answer.frame.rows.iter().skip(1) {
            let last = other.previous.as_ref().and_then(|previous| previous.text());
            assert!(last.unwrap_or(&other.statement).is_available(), "{course:?} {:?}", other.key);
        }
        assert!(reader.verify().await.unwrap());
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

/// Nobody is left at the last look, not even those who only had a lock.
#[cfg(test)]
#[tokio::test]
async fn an_empty_last_look_ends_the_wait_too() {
    let request = request("8.4.6").await;
    let mut reader = reader(&request, "8.4.6");
    reader.io.replies[13] = Ok(vec![]);
    let answer = observe_blocking(&mut reader).await.unwrap();
    assert_eq!(answer.request_end, BlockingRequestState::Missing);
    assert!(!answer.frame.rows.is_empty() && answer.closure.status.is_limited());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

fn damage_custody_fixture(reader: &mut Reader<Read>, defect: &str) {
    match defect {
        "event" => {
            for index in [8, 12] {
                let row = reader.io.replies[index].as_mut().unwrap()[2].with_fields(&[]);
                reader.io.replies[index].as_mut().unwrap()[2] = row.with_fields(&[("owner_event_id", Value::Null)]);
            }
        }
        "ticket" => {
            let row = reader.io.replies[12].as_mut().unwrap()[2].with_fields(&[]);
            reader.io.replies[12].as_mut().unwrap()[2] = row.with_fields(&[("ticket_address", 999u64.into())]);
        }
        "ended" => {
            reader.io.replies[13] =
                Ok(vec![holder("2020-01-01T06:00:01.300000Z", 102), gate("2020-01-01T06:00:01.300000Z")])
        }
        "prefix" => {
            for index in [8, 12] {
                for address in 4..=64 {
                    reader.io.replies[index].as_mut().unwrap().push(ticket(address, 3, "EXCLUSIVE", "PENDING"));
                }
            }
        }
        "convert" => {
            for index in [8, 12] {
                let row = reader.io.replies[index].as_mut().unwrap()[2].with_fields(&[]);
                reader.io.replies[index].as_mut().unwrap()[2] = row.with_fields(&[("lock_status", "CONVERT".into())]);
            }
        }
        "resource" => {
            for index in [8, 12] {
                let row = reader.io.replies[index].as_mut().unwrap()[2].with_fields(&[]);
                reader.io.replies[index].as_mut().unwrap()[2] =
                    row.with_fields(&[("object_name", "other_items".into())]);
            }
        }
        // The wait was over before the question: the session sleeps, or it's gone.
        "idle" | "gone" => {
            let sleeps = [("command", "Sleep".into()), ("state", "".into()), ("end_event_id", 3u64.into())];
            let root = reader.io.replies[5].as_mut().unwrap().remove(0).with_fields(&sleeps);
            reader.io.replies[5] = Ok(if defect == "idle" { vec![root] } else { vec![] });
            reader.io.replies.drain(6..14);
        }
        _ => panic!("unknown native custody fixture"),
    }
}

#[cfg(feature = "native-test-support")]
pub async fn acquire_blocking_fixture(
    version: &str,
    defect: Option<&str>,
) -> Result<(Box<ActivityFrame<MysqlActivityPoint>>, Box<BlockingCapture>)> {
    let request = request(version).await;
    let mut reader = reader(&request, version);
    if let Some(defect) = defect {
        damage_custody_fixture(&mut reader, defect);
    }
    let capture = observe_blocking(&mut reader).await?;
    assert!(reader.verify().await.unwrap());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    Ok((request.original, capture))
}
