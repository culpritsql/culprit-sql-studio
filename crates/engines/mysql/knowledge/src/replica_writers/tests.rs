use super::*;
use crate::{conflict_losers::test_support::read_between, reads::session::Rec};

fn stopped_with(receiver: Option<u32>, applier: Option<u32>) -> MysqlChannelFailure {
    MysqlChannelFailure { channel: "east".into(), receiver, applier, refused_login: None, source_purged: false }
}

fn variables(rows: &[(&str, &str)]) -> Result<ReplicaClientWrites> {
    let row =
        |&(name, value): &(&str, &str)| Rec::from_values(vec![("variable_name", name.into()), ("value", value.into())]);
    ReplicaClientWrites::from_native(&rows.iter().map(row).collect::<Vec<_>>())
}

fn found(logins: &[&str]) -> ReplicaWriters {
    ReplicaWriters {
        observed_at: "2026-12-31T07:10:02Z".into(),
        started_at: "2026-12-30T07:00:00Z".into(),
        logins: logins.iter().map(|login| (*login).into()).collect(),
        may_write: ReplicaClientWrites::Everybody,
    }
}

#[test]
fn only_a_row_that_differs_from_the_source_raises_the_question() {
    assert!(differs_from_its_source(&stopped_with(None, Some(1062))));
    assert!(differs_from_its_source(&stopped_with(None, Some(1032))));
    assert!(!differs_from_its_source(&stopped_with(Some(1236), None)), "the source's logs are gone");
    assert!(!differs_from_its_source(&stopped_with(Some(1045), None)), "the source refused the login");
    assert!(!differs_from_its_source(&stopped_with(Some(1062), None)), "the receiver changes no rows");
    assert!(!differs_from_its_source(&stopped_with(None, Some(1146))), "a missing table is another trouble");
}

#[test]
fn both_products_say_whom_they_let_write() {
    use ReplicaClientWrites::{Administrators, Everybody, Nobody};
    let mysql = |read_only, also| variables(&[("read_only", read_only), ("super_read_only", also)]).unwrap();
    assert_eq!([mysql("OFF", "OFF"), mysql("ON", "OFF"), mysql("ON", "ON")], [Everybody, Administrators, Nobody]);
    let mariadb = |read_only| variables(&[("read_only", read_only)]).unwrap();
    assert_eq!([mariadb("OFF"), mariadb("ON")], [Everybody, Administrators]);
    // The words of MariaDB 12.
    assert_eq!([mariadb("NO_LOCK"), mariadb("NO_LOCK_NO_ADMIN")], [Administrators, Nobody]);
    assert!(variables(&[]).is_err(), "a server without an answer isn't one that lets everybody write");
    assert!(variables(&[("read_only", "MAYBE")]).is_err());
}

#[test]
fn the_statement_names_logins_and_nothing_that_they_wrote() {
    for (flavor, login) in [(Flavor::Mysql, "u.USER"), (Flavor::Mariadb, "USER")] {
        let sql = logins_query(flavor);
        let (selected, _) = sql.split_once(" FROM ").unwrap();
        assert!(selected.ends_with("USER AS login") && !selected.contains(','), "{sql}");
        assert_eq!(sql.matches('?').count(), 1, "the number of rows is bound: {sql}");
        let only = format!("WHERE {login} IS NOT NULL AND {login}<>'system user'");
        assert!(sql.contains(&only), "the applier isn't a login: {sql}");
    }
}

#[test]
fn a_row_has_each_login_once_and_no_more_than_were_asked_for() {
    assert!(found(&[]).is_valid() && found(&["app", "report"]).is_valid());
    assert!(!found(&["app", "app"]).is_valid() && !found(&[""]).is_valid());
    let many: Vec<String> = (0..9).map(|number| format!("app{number}")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    assert!(found(&many[1..]).is_valid() && !found(&many).is_valid());
    let later = ReplicaWriters { started_at: "2026-12-31T08:00:00Z".into(), ..found(&["app"]) };
    assert!(!later.is_valid(), "it started after it was asked");
}

#[test]
fn a_capture_holds_only_what_its_own_read_found() {
    let its_own = read_between("2026-12-31T07:10:02Z", "2026-12-31T07:10:03Z");
    assert!(found(&["app"]).matches_read(&its_own));
    assert!(!found(&[""]).matches_read(&its_own));
    let later = read_between("2026-12-31T07:10:03Z", "2026-12-31T07:10:04Z");
    assert!(!found(&["app"]).matches_read(&later));
}
