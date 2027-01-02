use super::*;
use crate::reads::fixture::{Reader, row};

const AT: &str = "2026-01-17T10:00:01.000000Z";
const ID: &str = "271eb7d9-6889-4163-b4f9-2f6cdc82cd89";

fn ready<T>(work: impl Future<Output = T>) -> T {
    let mut work = std::pin::pin!(work);
    match work.as_mut().poll(&mut std::task::Context::from_waker(std::task::Waker::noop())) {
        std::task::Poll::Ready(value) => value,
        std::task::Poll::Pending => panic!("the scripted server answers at once"),
    }
}

fn read(rows: Vec<Row>) -> Result<LockWaits> {
    let mut reader = Reader { replies: [Ok(rows)].into(), ..Reader::default() };
    ready(read_lock_waits(&mut reader, vec![]))
}

fn seen(more: &[(&'static str, Option<&'static str>)]) -> Row {
    let mut fields = std::collections::BTreeMap::from([
        ("observed_at", Some(AT)),
        ("settings", Some("3")),
        ("transactions", Some("0")),
    ]);
    fields.extend(more.iter().copied());
    row(&fields.into_iter().collect::<Vec<_>>())
}

const WAIT: [(&str, Option<&str>); 9] = [
    ("waiter", None),
    ("tablet", Some("a994aa242378432")),
    ("blocker", Some(ID)),
    ("kind", Some("relation")),
    ("statements", Some("3")),
    ("longest_ms", Some("9338")),
    ("shortest_ms", Some("9140")),
    ("object", Some("shop.orders")),
    ("blocker_node", Some("E139828230D545DAA56AC4AC86FE83B8")),
];

#[test]
fn the_question_raises_the_limits_of_the_view_for_itself_alone() {
    let sql = lock_waits_sql();
    for setting in [
        "('yb_locks_min_txn_age','0')",
        "('yb_locks_max_transactions','200')",
        "('yb_locks_txn_locks_per_tablet','64')",
    ] {
        assert!(sql.contains(setting), "{setting}");
    }
    assert!(sql.contains("set_config(s.name,w.setting,true)"), "nothing of it outlives the statement");
    assert!(sql.contains("pg_catalog.left(l.tablet_id,15) AS tablet"), "match the tablet prefix in ASH");
    assert!(sql.contains(">=64)") && sql.ends_with("LIMIT 257"), "{sql}");
}

#[test]
fn transactions_and_nodes_are_named_as_the_poll_names_them() {
    let locks = read(vec![seen(&[&WAIT[..], &[("too_many_locks", Some(ID))]].concat())]).unwrap();
    let id = "271eb7d968894163b4f92f6cdc82cd89";
    assert_eq!(locks.too_many_locks, BTreeSet::from([id.to_owned()]));
    let expected = Wait {
        waiter: None,
        blocker: id.into(),
        blocker_node: Some("e139828230d545daa56ac4ac86fe83b8".into()),
        tablet: "a994aa242378432".into(),
        statements: 3,
        longest_ms: Counter::new(9_338),
        shortest_ms: Counter::new(9_140),
        is_advisory: false,
        object: Some("shop.orders".into()),
        index: None,
    };
    assert_eq!((locks.waits, locks.at.as_str()), (vec![expected], canonical_time(AT).unwrap().as_str()));
}

#[test]
fn an_answer_that_is_not_one_of_the_view_is_refused() {
    for wrong in [
        ("blocker", Some("somebody")),
        ("statements", None),
        ("longest_ms", Some("-1")),
        ("kind", None),
        ("observed_at", None),
        ("settings", Some("all")),
        ("too_many_locks", Some("somebody")),
    ] {
        let error = read(vec![seen(&[&WAIT[..], &[wrong]].concat())]).unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage, "{wrong:?}");
    }
    assert!(read(vec![]).is_err(), "even if nobody waits, the view says when it looked");
}

#[test]
fn a_wait_that_cannot_be_true_costs_only_itself_and_the_others_arent_all() {
    let wrong = || seen(&[&WAIT[..], &[("longest_ms", Some("-1"))]].concat());
    let whole = read(vec![seen(&WAIT)]).unwrap();
    for rows in [vec![wrong(), seen(&WAIT)], vec![seen(&WAIT), wrong()]] {
        assert_eq!(read(rows).unwrap(), LockWaits { is_complete: false, ..whole.clone() });
    }
}

#[test]
fn a_view_or_a_history_with_more_than_a_read_takes_is_not_complete() {
    for (rows, complete) in [(256, true), (257, false)] {
        assert_eq!(read(vec![seen(&WAIT); rows]).unwrap().is_complete, complete, "{rows}");
    }
    let sample = row(&[("pid", Some("7")), ("tablet", Some("a994aa242378432")), ("sampled_at", Some(AT))]);
    for (rows, complete) in [(500, true), (501, false)] {
        let mut reader = Reader { replies: [Ok(vec![sample.clone(); rows])].into(), ..Reader::default() };
        assert_eq!(ready(read_samples(&mut reader, OwnNode::Function)).unwrap().is_some(), complete, "{rows}");
    }
}
