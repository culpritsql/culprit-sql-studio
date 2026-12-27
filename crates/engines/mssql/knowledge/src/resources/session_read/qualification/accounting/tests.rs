//! What the host may take from the record of a session, and for which read.
use super::*;
use crate::{own_scopes::tests::Own, session_work::fixture};
use culprit_model::Counter;
use culprit_protocol::{CollectionTarget, SourcePartition, SourceShutdown};

/// The session worked for one second on one member of the server, and then its connection was closed.
fn record() -> RecordedSessionWork {
    let mut work = fixture::completed();
    work.close(SourceShutdown::Quiescent, 1);
    fixture::body(&work).into_unqualified()
}

fn owner(work: &RecordedSessionWork) -> NativeReadContext {
    work.interval.as_ref().unwrap().context.clone()
}

fn read_by(owner: &NativeReadContext) -> ReadOfSession<'_> {
    ReadOfSession {
        target: &owner.target,
        partition: &owner.partition,
        window: Some((&owner.observed_from, &owner.observed_until)),
        database_writable: owner.database_writable,
    }
}

#[test]
fn a_finished_session_measures_only_the_read_that_ran_in_it() {
    let work = record();
    assert!(work.is_sound() && !work.counted_nothing());
    let owner = owner(&work);
    assert!(work.measures(&read_by(&owner)));
    assert!(work.measures(&ReadOfSession { window: None, ..read_by(&owner) }), "a capture without its own times");

    let later = Some(("2020-01-01T07:00:00Z", "2020-01-01T07:00:01Z"));
    assert!(!work.measures(&ReadOfSession { window: later, ..read_by(&owner) }), "it had ended before the read");
    let role = owner.database_writable.map(|writable| !writable);
    assert!(!work.measures(&ReadOfSession { database_writable: role, ..read_by(&owner) }), "the server changed roles");
    let nowhere = SourcePartition::Target;
    let of_any_member = ReadOfSession { partition: &nowhere, ..read_by(&owner) };
    assert!(work.measures(&of_any_member), "a query history belongs to the database, whichever member answered");
    assert_eq!(work.summary_for("reference".into(), Some(&of_any_member)).binding, NativeReadOwnerBinding::Unverified);
    let mut elsewhere = owner.target.clone();
    let CollectionTarget::Database(database) = &mut elsewhere else { panic!("a database") };
    database.database = "another".into();
    assert!(!work.measures(&ReadOfSession { target: &elsewhere, ..read_by(&owner) }));

    for settlement in [NativeReadSettlement::Pending, NativeReadSettlement::Unconfirmed] {
        let open = RecordedSessionWork { settlement, ..work.clone() };
        assert_eq!(open.settlement(), settlement);
        assert!(!open.measures(&read_by(&owner)), "{settlement:?}");
    }
}

#[test]
fn only_work_on_this_member_is_charged_and_the_summary_says_whether_it_was_there() {
    let work = record();
    let owner = owner(&work);
    let charged = |owner: &NativeReadContext| {
        let mut cost = ReadCost { statements: 2, ..Default::default() };
        work.charge_to(owner, &mut cost);
        assert_eq!(cost.statements, 2);
        cost.cpu_ms
    };
    assert_eq!(charged(&owner), Some(7));
    assert_eq!(charged(&NativeReadContext { partition: SourcePartition::Target, ..owner.clone() }), None);

    let summary = |read: Option<&ReadOfSession<'_>>| work.summary_for("reference".into(), read);
    assert_eq!(summary(Some(&read_by(&owner))).binding, NativeReadOwnerBinding::Matched);
    assert_eq!(summary(None).binding, NativeReadOwnerBinding::Unverified);
    let role = owner.database_writable.map(|writable| !writable);
    let changed = summary(Some(&ReadOfSession { database_writable: role, ..read_by(&owner) }));
    assert_eq!(changed.binding, NativeReadOwnerBinding::Contradictory);
    assert!(changed.interval.is_some_and(|interval| interval.cpu_ms.is_none()), "it shows no numbers then");
}

#[test]
fn one_fact_of_sql_server_is_the_record_and_no_other() {
    let mut fact = Own::of_session_work(record());
    assert_eq!(fact.session_work(), Some(&record()));
    fact.session_work_mut().unwrap().interval.as_mut().unwrap().latest.as_mut().unwrap().cpu_ms =
        Some(Counter::new(99));
    assert_ne!(fact.session_work(), Some(&record()));
    let mut other = Own::ReadableSecondaryRecoveryScope;
    assert!(other.session_work().is_none() && other.session_work_mut().is_none());
}
