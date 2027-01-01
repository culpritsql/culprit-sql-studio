use super::*;
use crate::row::{Val, replace};
use culprit_protocol::CollectionStop::{InvalidPage, RowLimit};

fn answer(of_sessions: &str, begun: &str, in_databases: &str) -> NativeRow {
    let list = |text: &str| Val::Text(text.into());
    NativeRow::of(&[
        (OF_SESSIONS, list(of_sessions)),
        (BEGUN, list(begun)),
        (IN_DATABASES, list(in_databases)),
        (REFUSED, Val::Null),
    ])
}

const LATE: &str = "2020-01-01T07:59:00.1000000";
const EARLY: &str = "2020-01-01T07:58:30.1233333";

#[test]
fn a_session_shows_its_oldest_transaction_and_all_the_log_that_it_wrote_outside_of_tempdb() {
    let read = OpenTransactions::read(&answer(
        "51,9,1;51,8,0;52,9,1;",
        &format!("8,{EARLY};9,{LATE};"),
        "8,7,100;8,2,4000;8,5,30;9,7,1;",
    ));
    let transactions = read.unwrap();
    let oldest = MssqlSessionTransaction {
        id: "8".into(),
        began_without_offset: Some(EARLY.into()),
        opened_by_user: Some(false),
        log_bytes: Some(Counter::new(130)),
    };
    assert_eq!(transactions.of(51), Some(&oldest));
    assert_eq!(transactions.of(52).map(|open| open.id.as_str()), Some("9"));
    assert_eq!(transactions.of(53), None);
}

/// Two that began in the same tick are told apart by their numbers, and not by the order of the view.
#[test]
fn the_smaller_number_is_the_older_one_if_two_began_together() {
    let begun = format!("9,{EARLY};10,{EARLY};");
    for of_sessions in ["51,10,1;51,9,1;", "51,9,1;51,10,1;"] {
        let read = OpenTransactions::read(&answer(of_sessions, &begun, "9,7,0;10,7,0;")).unwrap();
        assert_eq!(read.of(51).map(|open| open.id.as_str()), Some("9"), "{of_sessions}");
    }
}

/// The views are read one after the other, and in a database only its own transactions count.
#[test]
fn a_transaction_counts_only_if_every_list_knows_it() {
    let one = format!("8,{EARLY};");
    for (begun, in_databases) in [("", "8,7,0;"), (one.as_str(), ""), (&one, "9,7,0;")] {
        assert_eq!(OpenTransactions::read(&answer("51,8,1;", begun, in_databases)), Ok(OpenTransactions::default()));
    }
}

#[test]
fn a_damaged_list_leaves_the_transactions_unread_and_never_empty() {
    let begun = format!("8,{EARLY};");
    let whole = answer("51,8,1;", &begun, "8,7,0;");
    assert!(OpenTransactions::read(&whole).is_ok());
    for (list, damaged) in [
        (OF_SESSIONS, "51,8,1"),
        (OF_SESSIONS, "51,8,2;"),
        (OF_SESSIONS, "70000,8,1;"),
        (OF_SESSIONS, "51,x,1;"),
        (BEGUN, "8,yesterday;"),
        (BEGUN, "8;"),
        (IN_DATABASES, "8,7;"),
        (IN_DATABASES, "8,7,-1;"),
        (IN_DATABASES, "8,db,1;"),
    ] {
        let read = OpenTransactions::read(&replace(&whole, &[(list, Val::Text(damaged.into()))]));
        assert_eq!(read, Err(UnreadAnswer::Stopped(InvalidPage)), "{list}: {damaged}");
    }
    for list in [OF_SESSIONS, BEGUN, IN_DATABASES] {
        let read = OpenTransactions::read(&replace(&whole, &[(list, Val::Null)]));
        assert_eq!(read, Err(UnreadAnswer::Stopped(InvalidPage)), "{list} is missing without a reason");
    }
    let odd = OpenTransactions::read(&replace(&whole, &[(REFUSED, Val::Text("300".into()))]));
    assert_eq!(odd, Err(UnreadAnswer::Stopped(InvalidPage)));
}

/// The oldest one could be among those that are missing.
#[test]
fn a_list_that_reached_its_limit_leaves_the_transactions_unread() {
    let read = |entries: usize| {
        let begun: String = (0..entries).map(|id| format!("{id},{EARLY};")).collect();
        OpenTransactions::read(&answer("51,8,1;", &begun, "8,7,0;")).map(|read| read.of(51).is_some())
    };
    assert_eq!(read(MOST_ENTRIES), Ok(true));
    assert_eq!(read(MOST_ENTRIES + 1), Err(UnreadAnswer::Stopped(RowLimit)));
}

#[test]
fn a_refusal_names_the_right() {
    let refused = [OF_SESSIONS, BEGUN, IN_DATABASES].map(|list| (list, Val::Null));
    let refused = replace(&replace(&answer("", "", ""), &refused), &[(REFUSED, Val::Int(297))]);
    let missing = SourceRefusal::missing_right(rights::SERVER_STATE.named);
    assert_eq!(OpenTransactions::read(&refused), Err(UnreadAnswer::Refused(Box::new(missing))));
    // Any other error ends the poll, and only the poll of a database leaves the others out.
    let sql = declaration();
    // A refusal can come after some rows. If the client had them, it would get two answers.
    assert!(sql.lines().all(|line| !line.trim_start().starts_with("SELECT") || line.contains("SELECT @")), "{sql}");
    assert!(sql.contains("IF ERROR_NUMBER() NOT IN(229,230,262,297,300,371,15247) THROW;"));
    assert!(sql.contains("WHERE @P1=0 OR t.database_id=DB_ID()") && sql.contains("SELECT TOP (5001)"));
}
