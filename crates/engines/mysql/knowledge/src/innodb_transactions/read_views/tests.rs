use super::*;
use crate::{
    connection_clients::tests::said_and_saved,
    innodb_transactions::gaps,
    reads::{
        Flavor,
        session::{Rec, Value},
    },
};
use culprit_model::SourceFailure;

const BEFORE: &str = "2026-12-30T14:00:00.000Z";
const AT: &str = "2026-12-30T14:05:00.000Z";
pub(crate) const LIST: Asked = Asked::List { with_application: true };

pub(crate) fn transaction(session: &str, surely: u64, seconds: impl Into<Value>) -> Rec {
    Rec::from_values(vec![
        ("id", "421".into()),
        ("session_id", session.into()),
        ("surely", surely.into()),
        ("seconds", seconds.into()),
        ("idle", 1u64.into()),
        ("login", "report".into()),
        ("host", "10.0.0.7".into()),
        ("db", "shop".into()),
        ("application", "nightly".into()),
    ])
}

fn holder(rows: &[Rec], coverage: Option<&StateSourceCoverage>) -> PurgeHolder {
    let mut views = HolderRows::of(coverage);
    for row in rows {
        let Answer::Holder(set) = answer(row, LIST).unwrap() else { panic!("a transaction") };
        views.record(AT, &set).unwrap();
    }
    views.between(BEFORE, AT)
}

fn said(holder: &PurgeHolder) -> String {
    said_and_saved(holder.details())
}

const RUN: &str = "2020-01-01T00:00:00Z";

fn blamed(holder: &PurgeHolder) -> Option<String> {
    let DerivedActor::WaitOwner(ActivityWaitOwner::Session { id, .. }) = holder.seen_session(RUN)?.actor else {
        panic!()
    };
    assert_eq!(holder.session(), Some(&*id));
    Some(id)
}

/// The two reads are five minutes apart, so whoever came in the second half can't have kept most of the new versions.
#[test]
fn a_sleeping_session_with_a_view_is_responsible_if_it_was_there_for_most_of_the_time() {
    let found = holder(&[transaction("42", 1, 151u64)], None);
    assert_eq!(blamed(&found), Some("42".into()));
    assert!(said(&found).starts_with("Session 42 has had a transaction open since"), "{}", said(&found));
    let session = found.seen_session(RUN).unwrap();
    let client = session.client.unwrap();
    let names = [client.application, client.user, client.host].map(|name| name.unwrap().to_string());
    assert_eq!(names, ["nightly", "report", "10.0.0.7"]);
    assert_eq!(session.database.as_deref(), Some("shop"));
    assert_eq!(session.transaction_age_ms, Some(Counter::new(151_000)));
    assert_eq!(session.state, Some(DerivedSessionState::IdleInTransaction), "it only waited for its application");

    let young = holder(&[transaction("42", 1, 150u64)], None);
    assert_eq!(blamed(&young), None);
    let text = said(&young);
    for part in [
        "Session 42 has had a transaction open since",
        "login report from the host 10.0.0.7",
        "nightly",
        "shop",
        "it only waited for its application",
        "too young to have kept most",
    ] {
        assert!(text.contains(part), "{part}: {text}");
    }
}

#[test]
fn a_transaction_with_changes_is_told_but_not_blamed_and_a_sure_one_comes_before_it() {
    let writer = || transaction("7", 0, 900u64);
    let found = holder(&[writer()], None);
    assert_eq!(blamed(&found), None);
    assert!(said(&found).contains("the server doesn't show whether it does"), "{}", said(&found));
    assert_eq!(blamed(&holder(&[transaction("42", 1, 200u64), writer()], None)), Some("42".into()));
    // The sure one came too late, so the oldest is the one to look at.
    let PurgeHolder::CanHold { holder } = holder(&[transaction("42", 1, 5u64), writer()], None) else { panic!() };
    assert_eq!(holder.session, "7");
}

#[test]
fn a_transaction_of_unknown_age_is_never_blamed() {
    let found = holder(&[transaction("42", 1, Value::Null)], None);
    assert_eq!(blamed(&found), None);
    let text = said(&found);
    assert!(text.contains("Session 42 has a transaction open.") && text.contains("doesn't say since when"), "{text}");
    // Next to one whose age is known, nobody can say that it's the oldest.
    let (unknown, known) = (|| transaction("42", 0, Value::Null), || transaction("7", 0, 5u64));
    for rows in [[unknown(), known()], [known(), unknown()]] {
        let PurgeHolder::CanHold { holder } = holder(&rows, None) else { panic!("two that can") };
        assert_eq!(holder.session, "7");
    }
}

/// A stored capture can come from outside, and then a number of something else would become an age.
#[test]
fn an_age_is_only_what_the_list_of_the_transactions_calls_so() {
    let Ok(Answer::Holder(set)) = answer(&transaction("42", 1, 151u64), LIST) else { panic!("a transaction") };
    assert!(HolderRows::default().record(AT, &set).is_ok());
    for (key, object) in [("rows", SOURCE), ("seconds", "another-list")] {
        let mut other = set.clone();
        (other.counters[0].key, other.counters[0].native_object) = (key.into(), object.into());
        assert!(HolderRows::default().record(AT, &other).is_err(), "{key} of {object}");
    }
}

#[test]
fn nobody_is_only_said_after_a_complete_answer() {
    let whole = StateSourceCoverage::collected(SOURCE.into(), 0);
    assert_eq!(holder(&[], Some(&whole)), PurgeHolder::Nobody);
    assert!(said(&holder(&[], None)).contains("the list of them is missing"));
    let left_out = SourceFailure::of(&lists::left_out(), &["PROCESS"]);
    let left_out = StateSourceCoverage::unavailable(SOURCE.into(), left_out, None);
    let text = said(&holder(&[], Some(&left_out)));
    assert!(text.contains("So many sessions wait for a row"), "{text}");
}

#[test]
fn a_long_queue_leaves_out_the_list_and_the_text_of_mariadb_still_names_the_oldest() {
    let queue = Rec::from_values(vec![("id", Value::Null), (gaps::NOW, 1_000u64.into())]);
    assert!(matches!(answer(&queue, LIST), Ok(Answer::LeftOut)));
    let text = "LIST OF TRANSACTIONS FOR EACH SESSION:
---TRANSACTION (0xffff641c4100), ACTIVE 900 sec
0 lock struct(s), heap size 1128, 0 row lock(s)
MariaDB thread id 11, OS thread handle 281472325537792, query id 33 10.0.0.1 app
Trx read view will not see trx with id >= 57, sees < 57
--------
END OF INNODB MONITOR OUTPUT
";
    let row = |text: &str| Rec::from_values(vec![("Status", text.into())]);
    let Ok(Answer::Holder(set)) = answer(&row(text), Asked::Text) else { panic!("a view") };
    let mut views = HolderRows::default();
    views.record(AT, &set).unwrap();
    assert_eq!(blamed(&views.between(BEFORE, AT)), Some("11".into()));
    assert!(matches!(answer(&row(&text.replace("Trx read", "Other")), Asked::Text), Ok(Answer::Nobody)));
}

/// The server looks at the limit before it makes its list, so a server without a backlog isn't asked for one.
#[test]
fn the_list_is_only_made_for_a_backlog_and_a_short_queue() {
    for (version, is_dear) in [("8.4.11", false), ("5.7.44", true), ("11.8.9-MariaDB", true)] {
        let lists = InnodbLists::of(Flavor::of_version(version), version);
        for with_application in [true, false] {
            let sql = query(lists, Asked::List { with_application });
            assert_eq!(sql.contains("session_connect_attrs"), with_application, "{sql}");
            let (_, list) = sql.split_once("information_schema.INNODB_TRX WHERE ").unwrap();
            let (list, _) = list.split_once(" LIMIT 100000) t").unwrap();
            assert!(list.contains("@@GLOBAL.innodb_max_purge_lag>0 AND "), "{version}: {list}");
            assert_eq!(list.contains("<=200"), is_dear, "{version}: {list}");
            // Whoever can be responsible comes first, so a few rows are enough.
            assert!(sql.ends_with("ORDER BY surely DESC, seconds DESC, t.trx_mysql_thread_id LIMIT 20"), "{sql}");
        }
    }
}
