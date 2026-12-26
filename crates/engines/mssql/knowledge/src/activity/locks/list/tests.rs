use super::*;
use crate::capture_recipes::DECLARED;
use crate::row::Val;
use culprit_protocol::CollectionBudget;

#[test]
fn an_answer_that_needs_the_list_says_why_there_is_none() {
    let answered = |list: &str, held| {
        LockList::read(&NativeRow::of(&[("list", Val::Text(list.into())), ("locks_held", held)]))
            .and_then(LockList::require)
    };
    assert!(answered("read", Val::Int(43)).is_ok());
    assert!(answered("read", Val::Null).is_ok(), "nobody waited, so nobody asked for the counter");
    let said = |list, held| answered(list, held).unwrap_err().summary_message().render();
    let too_many = "SQL Server holds more locks than Culprit lists, because it spends CPU time on each of them";
    assert_eq!(said("too-long", Val::Int(250_001)), too_many);
    assert!(said("unknown", Val::Null).starts_with("SQL Server didn't say how many locks it holds"));
    assert_eq!(answered("refused", Val::Null).unwrap_err().code, ErrorCode::PermissionDenied);
    for (list, held) in [("too-long", Val::Null), ("something", Val::Int(1)), ("too-long", Val::Int(-1))] {
        assert_eq!(answered(list, held).unwrap_err().code, invalid_data().code, "{list}");
    }
}

/// Each read of the view lists all locks of the server, however few of them a filter keeps.
#[test]
fn every_statement_lists_the_locks_once_and_only_after_the_counter() {
    let mut asked = 0;
    for read in DECLARED {
        for sql in read.sql.templates(&CollectionBudget::default()).unwrap() {
            let parts = sql.split("sys.dm_tran_locks").collect::<Vec<_>>();
            if let [before, rest @ ..] = &parts[..]
                && !rest.is_empty()
            {
                asked += 1;
                assert_eq!(rest.len(), 1, "{}: {sql}", read.id);
                let counter = before.find("counter_name=N'Lock Blocks'").expect(read.id);
                assert!(before[counter..].contains("IF @held<=@most"), "{}: {sql}", read.id);
            }
        }
    }
    assert!(asked > 0);
}
