use super::*;

/// What an incident is about, and when it was seen last.
type Open = (&'static str, UtcInstant);

fn at(minute: u32) -> UtcInstant {
    UtcInstant::parse(&format!("2026-12-30T12:{minute:02}:00Z")).unwrap()
}

fn other(answers: bool, open: &[Open]) -> OtherTarget<Open> {
    OtherTarget { answers, open: open.to_vec() }
}

fn this((about, last_seen): &Open) -> Option<&UtcInstant> {
    (*about == "this").then_some(last_seen)
}

/// Whether the poll at half past leaves the trouble called "this" to another target.
fn is_taken(on: &OnThisServer<Open>, trouble: TroubleOf, database: Option<&str>) -> bool {
    on.takes(trouble, database, &at(30), this)
}

#[test]
fn a_request_belongs_to_its_database_as_long_as_that_one_answers() {
    for answers in [true, false] {
        let on = OnThisServer::Itself(Some(other(answers, &[])));
        assert!(!is_taken(&on, TroubleOf::Database, Some("sales")));

        let on = OnThisServer::Databases([("sales".into(), other(answers, &[]))].into());
        assert_eq!(is_taken(&on, TroubleOf::Database, Some("sales")), answers);
        for nobody_watches in [Some("stock"), None] {
            assert!(!is_taken(&on, TroubleOf::Database, nobody_watches), "{nobody_watches:?}");
        }
    }
    for alone in [OnThisServer::Itself(None), OnThisServer::Databases(BTreeMap::new())] {
        for trouble in [TroubleOf::Database, TroubleOf::Server] {
            assert!(!is_taken(&alone, trouble, Some("sales")));
        }
    }
}

/// An answer of the server isn't enough, because it can miss what the database sees. An open incident is.
#[test]
fn a_database_has_a_shortage_until_the_server_has_it() {
    for answers in [true, false] {
        for (open, is_there) in [(vec![], false), (vec![("other", at(29))], false), (vec![("this", at(29))], true)] {
            let on = OnThisServer::Itself(Some(other(answers, &open)));
            assert_eq!(is_taken(&on, TroubleOf::Server, Some("sales")), is_there, "{answers} {open:?}");
            let goes_on_in = on.at_the_server(TroubleOf::Server, &at(30), this);
            assert_eq!(goes_on_in, open.first().filter(|_| is_there));
            assert_eq!(on.at_the_server(TroubleOf::Database, &at(30), this), None, "a request's trouble stays");
        }
    }
}

/// If a database has one too, that one ends. The server never waits for it.
#[test]
fn the_server_always_has_its_own_shortage() {
    let on = OnThisServer::Databases([("sales".into(), other(true, &[("this", at(29))]))].into());
    assert!(!is_taken(&on, TroubleOf::Server, Some("sales")));
    assert_eq!(on.at_the_server(TroubleOf::Server, &at(30), this), None);
}

#[test]
fn an_open_incident_stays_where_it_is_until_nobody_saw_it_for_long() {
    let forgotten = UtcInstant::parse("2026-12-20T12:00:00Z").unwrap();
    for (last_seen, stays) in [(at(29), true), (forgotten, false)] {
        let server = OnThisServer::Itself(Some(other(false, &[("this", last_seen.clone())])));
        let database = OnThisServer::Databases([("sales".into(), other(false, &[("this", last_seen)]))].into());
        assert_eq!(is_taken(&server, TroubleOf::Database, Some("sales")), stays);
        assert_eq!(is_taken(&server, TroubleOf::Server, Some("sales")), stays);
        assert_eq!(server.at_the_server(TroubleOf::Server, &at(30), this).is_some(), stays);
        assert_eq!(is_taken(&database, TroubleOf::Database, Some("sales")), stays);
    }
}
