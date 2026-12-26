use super::*;
use crate::{
    member_loss::test_support::lost_member,
    reads::session::{Rec, Value},
};
use MemberLogEvent::{Reachable, Removed, Unreachable};

const MEMBER: &str = "c.example:3306";

/// Between the last list that had the member and the first one without it.
fn asked() -> MemberLogRequest {
    MemberLogRequest::about(&lost_member()).unwrap()
}

fn row(code: &str, text: &str) -> Rec {
    Rec::from_values(vec![
        ("logged_microseconds", Value::UInt(1_798_268_460_000_001)),
        ("error_code", code.into()),
        ("message", text.into()),
    ])
}

fn entry(event: MemberLogEvent, second: u32) -> MemberLogEntry {
    MemberLogEntry { logged_at: format!("2026-12-26T07:01:{second:02}.000000Z"), event }
}

fn log(entries: &[MemberLogEntry]) -> Result<GroupMemberLog> {
    asked().answer("2026-12-26T07:10:01Z".into(), entries.to_vec())
}

#[test]
fn the_question_is_about_the_member_and_the_time_in_which_it_went() {
    let asked = asked();
    assert_eq!(
        (&*asked.address, &*asked.from, &*asked.until),
        (MEMBER, "2026-12-26T07:00:00Z", "2026-12-26T07:05:00Z"),
        "the second list without it says nothing new about when it went"
    );
    assert_eq!(asked.microseconds().unwrap(), [1_798_268_400_000_000, 1_798_268_700_000_000]);
    let mut nameless = lost_member();
    nameless.member.address = None;
    assert!(MemberLogRequest::about(&nameless).is_none(), "the log knows a member only by its address");
}

#[test]
fn an_entry_is_about_the_member_only_if_it_has_its_whole_address() {
    let read = |code, text: &str| asked().decode(&row(code, text)).unwrap().map(|entry| entry.event);
    let lost =
        |member| format!("Plugin group_replication reported: 'Member with address {member} has become unreachable.'");
    let removed = |members| format!("Plugin group_replication reported: 'Members removed from the group: {members}'");
    assert_eq!(read("MY-011493", &lost(MEMBER)), Some(Unreachable));
    let back = "Plugin group_replication reported: 'Member with address c.example:3306 is reachable again.'";
    assert_eq!(read("MY-011494", back), Some(Reachable));
    assert_eq!(read("MY-011499", &removed(MEMBER)), Some(Removed));
    assert_eq!(read("MY-011499", &removed("b.example:3306, c.example:3306")), Some(Removed));
    assert_eq!(read("MY-011493", &lost("c.example:33060")), None);
    assert_eq!(read("MY-011499", &removed("abc.example:3306, b.example:3306")), None);
    assert!(asked().decode(&row("MY-011503", &removed(MEMBER))).is_err(), "nobody asked for this code");
}

#[test]
fn the_statement_asks_for_three_codes_in_a_bound_time_and_selects_nothing_else() {
    let sql = query();
    assert!(sql.contains("ERROR_CODE IN ('MY-011493', 'MY-011494', 'MY-011499')"), "{sql}");
    assert_eq!(sql.matches('?').count(), 4, "the time, the address and the number of rows are bound: {sql}");
    assert!(sql.ends_with("ORDER BY LOGGED DESC LIMIT ?"), "{sql}");
}

#[test]
fn an_answer_has_only_entries_from_the_time_that_it_was_asked_about() {
    let at = |logged_at: &str| log(&[MemberLogEntry { logged_at: logged_at.into(), event: Removed }]).is_ok();
    assert!(!at("2026-12-26T07:00:00Z"), "the list still had the member then");
    assert!(at("2026-12-26T07:00:00.000001Z"));
    assert!(at("2026-12-26T07:05:00Z"));
    assert!(!at("2026-12-26T07:05:00.000001Z"));
    assert!(log(&[entry(Removed, 20), entry(Unreachable, 5)]).is_ok());
    assert!(log(&[entry(Unreachable, 5), entry(Removed, 20)]).is_err(), "the newest comes first");
    let many = vec![entry(Removed, 5); MAX_MEMBER_LOG_ENTRIES + 1];
    assert!(log(&many[1..]).is_ok() && log(&many).is_err());
    assert!(asked().answer("2026-12-26T07:04:59Z".into(), vec![]).is_err(), "it was asked before that time was over");
}
