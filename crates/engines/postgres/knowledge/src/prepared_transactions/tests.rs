use super::*;
use crate::{
    fixtures::blocking_rows::{Reader, activity_frame, metadata},
    reads::native::activity::ActivityFrame,
    relation_locks::PostgresLockPoint,
};
use PreparedTransaction::{Ended, OneOfSeveral};
use culprit_protocol::text_query::Row;

/// A lock of a prepared transaction on what session 1 waits for.
struct Lock {
    wanted: &'static str,
    waited: Option<&'static str>,
    granted: &'static str,
    number: &'static str,
    named: Option<(&'static str, &'static str)>,
}

/// Session 1 waits for the end of transaction 1943, as it does for a row that this one changed.
const ROW: Lock = Lock {
    wanted: "ShareLock",
    waited: Some("1943"),
    granted: "ExclusiveLock",
    number: "3/9",
    named: Some(("1943", "order-7")),
};
/// Session 1 wants to read a whole table that others have changed.
const TABLE: Lock = Lock { waited: None, granted: "RowExclusiveLock", ..ROW };

fn row(lock: &Lock) -> Row {
    let fields = [
        ("pid", Some("1")),
        ("wanted", Some(lock.wanted)),
        ("waited", lock.waited),
        ("granted", Some(lock.granted)),
        ("number", Some(lock.number)),
        ("xid", lock.named.map(|named| named.0)),
        ("gid", lock.named.map(|named| named.1)),
    ];
    Row::from_fields(fields.map(|(name, value)| (name.to_owned(), value.map(str::to_owned))))
}

fn waits_for(owners: Vec<ActivityWaitOwner>) -> ActivityFrame {
    let mut frame = activity_frame(vec![metadata(1, "42", true)]);
    frame.records[0].facts.as_mut().unwrap().wait.as_mut().unwrap().owners = owners;
    frame
}

fn unnamed(frame: &mut ActivityFrame) -> Vec<&mut Point<PostgresLockPoint>> {
    behind_unnamed(frame.records.iter_mut().filter_map(|record| record.facts.as_mut()))
}

/// The IDs of the transactions in front of session 1, each with what is known about it.
async fn told(locks: &[Lock]) -> Vec<(String, PreparedTransaction)> {
    let mut frame = waits_for(vec![any()]);
    let mut reader = Reader::new(vec![Ok(locks.iter().map(row).collect())]);
    name(&mut reader, unnamed(&mut frame)).await.unwrap();
    let point = frame.records[0].facts.as_ref().unwrap();
    assert!(point.is_valid(), "{point:?}");
    let owners = &point.wait.as_ref().unwrap().owners;
    let unseen = &point.session_context.unseen_owners;
    assert_eq!(owners.len(), unseen.len());
    let known = owners.iter().map(|owner| {
        let ActivityWaitOwner::Transaction { native_id, owner: TransactionWaitOwner::Prepared } = owner else {
            panic!("{owner:?}")
        };
        let Some(DerivedUnseen::Prepared(known)) = unseen.get(native_id) else { panic!("{unseen:?}") };
        (native_id.clone(), known.clone())
    });
    known.collect()
}

fn known(id: &str, literal: &str) -> (String, PreparedTransaction) {
    let commands = ["COMMIT PREPARED", "ROLLBACK PREPARED"];
    (format!("xid {id}"), PreparedTransaction::named(literal.into(), commands))
}

#[tokio::test]
async fn a_name_is_written_as_the_command_that_ends_the_transaction_takes_it() {
    for (name, literal) in [
        ("order-7", "'order-7'"),
        ("it's order-7", "'it''s order-7'"),
        (r"a\b", r"E'a\\b'"),
        // A number without quotes would be refused.
        ("1943", "'1943'"),
    ] {
        let told = told(&[Lock { named: Some(("1943", name)), ..ROW }]).await;
        assert_eq!(told, [known("1943", literal)]);
        let PreparedTransaction::Named { roll_back, .. } = &told[0].1 else { panic!("{told:?}") };
        assert_eq!(*roll_back, format!("ROLLBACK PREPARED {literal}"));
    }
}

/// The number begins again in each session, so two transactions can have the same.
#[tokio::test]
async fn of_two_with_the_same_number_only_the_id_that_the_session_waits_for_tells_which_it_is() {
    let other = Some(("1950", "order-8"));
    assert_eq!(told(&[ROW, Lock { named: other, ..ROW }]).await, [known("1943", "'order-7'")]);
    assert_eq!(told(&[TABLE, Lock { named: other, ..TABLE }]).await, [("0".into(), OneOfSeveral)]);
    // The one with another number is certain, and one more is there.
    let third = Lock { number: "4/2", named: Some(("1960", "order-9")), ..TABLE };
    assert_eq!(
        told(&[TABLE, Lock { named: other, ..TABLE }, third]).await,
        [("0".into(), OneOfSeveral), known("1960", "'order-9'")]
    );
}

#[tokio::test]
async fn everybody_whose_lock_is_in_the_way_is_named_and_nobody_else() {
    let writer = |number, xid, gid| Lock { number, named: Some((xid, gid)), ..TABLE };
    let reader = Lock { granted: "AccessShareLock", number: "5/1", named: Some(("1970", "a report")), ..TABLE };
    let both = [known("1943", "'order-7'"), known("1950", "'order-8'")];
    assert_eq!(told(&[TABLE, writer("4/2", "1950", "order-8"), reader]).await, both);
    // Nobody here knows what a later release calls its locks.
    let unknown = Lock { granted: "SomeNewLock", ..TABLE };
    assert_eq!(told(&[unknown]).await, [("0".into(), OneOfSeveral), known("1943", "'order-7'")]);
}

#[tokio::test]
async fn one_that_ended_meanwhile_and_too_many_locks_leave_it_without_a_name() {
    assert_eq!(told(&[]).await, [("0".into(), Ended)]);
    assert_eq!(told(&[Lock { named: None, ..ROW }]).await, [("0".into(), Ended)]);
    // A full page of 512 can still identify one transaction. One extra row proves the answer is incomplete.
    let many: Vec<_> = (0..513).map(|_| ROW).collect();
    assert_eq!(told(&many[..512]).await, [known("1943", "'order-7'")]);
    assert_eq!(told(&many).await[0], ("0".into(), OneOfSeveral));
}

#[tokio::test]
async fn nobody_asks_unless_somebody_waits_for_one_without_a_name() {
    let session = ActivityWaitOwner::Session { id: "9".into(), generation: None };
    for owners in [vec![], vec![session.clone()], vec![prepared("xid 1943".into())]] {
        let mut frame = waits_for(owners);
        name(&mut Reader::new(vec![]), unnamed(&mut frame)).await.unwrap();
    }
    // The others in front of the session stay where they are.
    let mut frame = waits_for(vec![session.clone(), any(), session.clone()]);
    name(&mut Reader::new(vec![Ok(vec![row(&ROW)])]), unnamed(&mut frame)).await.unwrap();
    let owners = &frame.records[0].facts.as_ref().unwrap().wait.as_ref().unwrap().owners;
    assert_eq!(*owners, [session.clone(), prepared("xid 1943".into()), session]);
}
