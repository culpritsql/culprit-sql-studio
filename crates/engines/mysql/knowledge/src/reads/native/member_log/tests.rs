use super::*;
use crate::reads::{
    session::Rec,
    testing::{Read, complete},
};

const FROM: u64 = 1_798_268_400_000_000;

fn asked() -> MemberLogRequest {
    MemberLogRequest {
        address: "c.example:3306".into(),
        from: "2026-12-26T07:00:00Z".into(),
        until: "2026-12-26T07:05:00Z".into(),
    }
}

fn row(after: u64, member: &str) -> Rec {
    let text = format!("Plugin group_replication reported: 'Members removed from the group: {member}'");
    Rec::from_values(vec![
        ("logged_microseconds", Value::UInt(FROM + after)),
        ("error_code", "MY-011499".into()),
        ("message", text.into()),
    ])
}

#[test]
fn the_server_gets_the_time_the_address_and_one_row_more_than_the_limit() {
    let mut reader = Read::with(vec![Ok(vec![row(3, "c.example:3306")])]);
    let found = complete(read(&mut reader, &asked(), 2)).unwrap();
    assert!(found.complete);
    assert_eq!(found.entries.len(), 1);
    let (sql, bound, limit) = &reader.queries[0];
    assert_eq!((sql, *limit), (&query(), 3));
    let until = FROM + 300_000_000;
    assert_eq!(*bound, [Value::UInt(FROM), Value::UInt(until), "c.example:3306".into(), Value::UInt(3)]);
}

#[test]
fn a_log_with_more_entries_than_the_limit_is_not_complete() {
    let rows = (1..=3).rev().map(|after| row(after, "c.example:3306")).collect();
    let found = complete(read(&mut Read::with(vec![Ok(rows)]), &asked(), 2)).unwrap();
    assert!(!found.complete);
    assert_eq!(found.entries.len(), 2);
    assert!(found.entries[0].logged_at.ends_with("00.000003Z"), "the newest stay: {:?}", found.entries);
}

#[test]
fn another_member_whose_address_contains_this_one_is_left_out() {
    let rows = vec![row(2, "c.example:33060"), row(1, "c.example:3306")];
    let found = complete(read(&mut Read::with(vec![Ok(rows)]), &asked(), 4)).unwrap();
    assert!(found.complete);
    assert_eq!(found.entries.len(), 1);
}
