use super::*;
use crate::row::Val;

fn row(utc: &str, local: &str, login: Val) -> NativeRow {
    let text = |value: &str| Val::Text(value.into());
    let columns =
        [("observed_at", text(utc)), ("native_observed_at", text(local)), ("collector_login_without_offset", login)];
    NativeRow::of(&columns)
}
fn login(utc: &str, local: &str, login: &str) -> Option<String> {
    own(&row(utc, local, Val::Text(login.into()))).map(|at| at.as_str().to_owned())
}

#[test]
fn a_login_is_a_moment_only_where_the_local_time_is_utc() {
    let known = login("2026-12-30T10:00:00.5Z", "2026-12-30T10:00:00.5010000", "2026-12-30T09:58:07.1230000");
    assert_eq!(known, UtcInstant::parse("2026-12-30T09:58:07.123Z").ok().map(|at| at.as_str().to_owned()));
    // Two minutes are too long for the time between the two clocks, so one of them is wrong.
    for local in ["2026-12-30T11:00:00.5", "2026-12-30T10:15:00.5", "2026-12-30T10:02:00.5", "2026-12-30T09:30:00.5"] {
        assert_eq!(login("2026-12-30T10:00:00.5Z", local, "2026-12-30T09:58:07.123"), None, "{local}");
    }
}

/// In London the hour from one to two comes twice on this day, first as summer time.
#[test]
fn the_hour_that_comes_twice_never_makes_a_login_look_earlier() {
    let first_pass = login("2026-10-25T00:50:00Z", "2026-10-25T01:50:00", "2026-10-25T01:30:00.000");
    assert_eq!(first_pass, None, "the local time isn't UTC yet");
    // Now it is, and the login of the first pass looks an hour later than it was. The last read was at 00:45.
    let second_pass = login("2026-10-25T01:10:00Z", "2026-10-25T01:10:00", "2026-10-25T01:30:00.000").unwrap();
    assert!(second_pass.as_str() > "2026-10-25T00:45", "it proves nothing about the time before it: {second_pass}");
}

#[test]
fn a_session_that_is_still_logging_in_proves_nothing() {
    let at = ("2026-12-30T10:00:00Z", "2026-12-30T10:00:00");
    for unfinished in ["1900-01-01T00:00:00.0000000", "1900-01-01T00:00:00", "", "soon"] {
        assert_eq!(login(at.0, at.1, unfinished), None, "{unfinished}");
    }
    assert_eq!(own(&row(at.0, at.1, Val::Null)), None);
    assert_eq!(own(&NativeRow::of(&[("observed_at", Val::Text(at.0.into()))])), None, "nobody asked for it");
}
