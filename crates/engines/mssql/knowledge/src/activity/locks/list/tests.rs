use super::*;
use crate::capture_recipes::DECLARED;
use crate::row::Val;
use culprit_protocol::CollectionBudget;

#[test]
fn an_answer_that_needs_the_list_says_why_there_is_none() {
    let answered =
        |list: &str| LockList::read(&NativeRow::of(&[("list", Val::Text(list.into()))])).and_then(LockList::require);
    assert!(answered("read").is_ok());
    let refused = answered("refused").unwrap_err();
    assert_eq!(refused.code, ErrorCode::PermissionDenied);
    assert!(refused.hint.unwrap().contains("##MS_ServerStateReader##"), "the right in an elastic pool");
    assert_eq!(answered("something").unwrap_err().code, invalid_data().code);
    assert!(LockList::read(&NativeRow::of(&[("list", Val::Null)])).is_err(), "neither read nor refused");
}

/// Each read of the view lists all locks of the server, however few of them a filter keeps.
#[test]
fn every_statement_lists_the_locks_once_and_says_if_that_was_refused() {
    let mut asked = 0;
    for read in DECLARED {
        for sql in read.sql.templates(&CollectionBudget::default()).unwrap() {
            let parts = sql.split("sys.dm_tran_locks").collect::<Vec<_>>();
            if let [before, rest @ ..] = &parts[..]
                && !rest.is_empty()
            {
                asked += 1;
                let [after] = rest else { panic!("{} lists them {} times: {sql}", read.id, rest.len()) };
                let tried = before.rsplit_once("BEGIN TRY\n").expect(read.id).1;
                assert!(!tried.contains("END TRY"), "{}: {sql}", read.id);
                let after = after.split_once(';').unwrap().1;
                assert!(after.starts_with("\n SET @list='read';\nEND TRY\nBEGIN CATCH\n"), "{}: {sql}", read.id);
            }
        }
    }
    assert!(asked > 0);
}

/// No counter goes down in time when many locks are released. With a limit on it, nobody would get the name of whoever blocked
/// right after a large transaction.
#[test]
fn no_counter_decides_whether_the_locks_are_listed() {
    for read in DECLARED {
        for sql in read.sql.templates(&CollectionBudget::default()).unwrap() {
            let lists = sql.contains("sys.dm_tran_locks");
            assert!(!lists || !sql.contains("sys.dm_os_performance_counters"), "{}: {sql}", read.id);
        }
    }
}
