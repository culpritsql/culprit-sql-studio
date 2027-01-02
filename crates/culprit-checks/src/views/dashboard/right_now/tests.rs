//! What the tile about the current sessions counts, and what it leads with.
use super::*;
use crate::blocking::analyze_graph_in;
use culprit_check_kit::test_support::profile::PROFILE;
use culprit_model::Environment;

fn session(id: &str, state: &str, change: impl FnOnce(&mut Session)) -> Session {
    let mut session = Session {
        resource_usage: None,
        progress_eligible: None,
        blocking_status: None,
        sql_context: None,
        activity_key: None,
        action_target: None,
        id: id.into(),
        user: None,
        application: None,
        host: None,
        database: None,
        state: state.into(),
        command: None,
        wait: None,
        waiting_on_lock: None,
        wait_resources: None,
        wait_ms: None,
        blocked_by: None,
        elapsed_ms: None,
        transaction_ms: None,
        cpu_ms: None,
        reads: None,
        sql: None,
        code: None,
        sql_unavailable: None,
        maintenance: None,
    };
    change(&mut session);
    session
}

fn running(id: &str, elapsed_ms: f64) -> Session {
    session(id, "active", |session| session.elapsed_ms = Some(elapsed_ms))
}

fn blocked(id: &str, wait_ms: f64) -> Session {
    session(id, "active", |session| {
        (session.blocked_by, session.wait_ms) = (Some("head".into()), Some(wait_ms));
        session.elapsed_ms = Some(wait_ms);
    })
}

fn idle(id: &str, transaction_ms: f64) -> Session {
    session(id, "idle in transaction", |session| session.transaction_ms = Some(transaction_ms))
}

fn tile_of(sessions: &[Session], blocking_incomplete: bool) -> Tile {
    tile_for(sessions, blocking_incomplete, None)
}

fn tile_for(sessions: &[Session], blocking_incomplete: bool, unseen_sessions: Option<&ReportText>) -> Tile {
    let blocking = analyze_graph_in::<(), _>(&PROFILE, sessions, &[], &[]);
    let input = LiveStateInput {
        taken_at: "2026-10-11T12:00:00Z",
        unseen_sessions,
        notes: &[],
        sessions,
        chains: blocking.as_ref().map_or(&[], |blocking| &blocking.chains),
        waiting: blocking.as_ref().map_or(0, |blocking| blocking.waiting),
        blocking_incomplete,
    };
    now(&PROFILE, input)
}

fn metric(tile: &Tile, key: &str) -> Option<f64> {
    tile.metrics.iter().find(|metric| metric.key == key).unwrap().value
}

#[test]
fn a_blocked_session_leads_the_tile() {
    let tile = tile_of(&[blocked("a", 30_000.0), blocked("b", 5.0), running("c", 900.0)], false);
    assert_eq!(tile.status, TileStatus::Bad, "the longest wait grades it");
    assert_eq!(tile.takeaway, "Session head is reported as a blocker; 2 sessions wait behind it.");
    assert_eq!([metric(&tile, "active"), metric(&tile, "blocked")], [Some(3.0), Some(2.0)]);
    let status = |id: &str| tile.items.iter().find(|item| item.id == id).unwrap().status.unwrap();
    assert_eq!([status("a"), status("b"), status("c")], [TileStatus::Bad, TileStatus::Info, TileStatus::Good]);

    let one = tile_of(&[blocked("a", 29_999.0)], false);
    assert_eq!(one.status, TileStatus::Watch);
    assert_eq!(metric(&tile_of(&[blocked("a", 5.0)], true), "blocked"), None, "not all locks were visible");
}

/// SQL Server has one row for each request, and the requests of one session can wait at the same time.
#[test]
fn a_session_that_waits_twice_is_counted_once() {
    let tile = tile_of(&[blocked("a", 5.0), blocked("a", 7.0)], false);
    assert_eq!(metric(&tile, "blocked"), Some(1.0));
    assert_eq!(tile.takeaway, "Session head is reported as a blocker; 1 session waits behind it.");
}

#[test]
fn one_long_wait_leads_before_two_short_ones() {
    let behind = |head: &str, id: &str, wait_ms| Session { blocked_by: Some(head.into()), ..blocked(id, wait_ms) };
    let waits = [behind("short", "a", 2_000.0), behind("short", "b", 2_000.0), behind("long", "c", 600_000.0)];
    let tile = tile_of(&waits, false);
    assert_eq!(tile.status, TileStatus::Bad);
    assert_eq!(tile.takeaway, "Session long is reported as a blocker; 1 session waits behind it.");
    assert_eq!(metric(&tile, "blocked"), Some(3.0));
    let heads = tile.items.iter().map(|item| (item.id.as_str(), item.status.unwrap()));
    assert_eq!(heads.take(2).collect::<Vec<_>>(), [("long", TileStatus::Bad), ("short", TileStatus::Watch)]);
}

/// Ten minutes with an open transaction and nothing running needs a look.
#[test]
fn a_transaction_left_open_leads_after_ten_minutes() {
    let tile = |ages: &[f64]| {
        let sessions: Vec<_> = ages.iter().enumerate().map(|(at, &age)| idle(&format!("s{at}"), age)).collect();
        let tile = tile_of(&sessions, false);
        (tile.status, metric(&tile, "idle-in-transaction"), metric(&tile, "long-idle-in-transaction"), tile.takeaway)
    };
    let (status, idle, long, said) = tile(&[599_999.0, 600_000.0]);
    assert_eq!((status, idle, long), (TileStatus::Watch, Some(2.0), Some(1.0)));
    assert!(said.starts_with("Session s1 is idle"), "{said}");
    let (status, idle, long, said) = tile(&[599_999.0]);
    assert_eq!((status, idle, long), (TileStatus::Good, Some(1.0), Some(0.0)));
    assert_eq!(said, "Nothing is running right now.");
}

#[test]
fn a_run_of_a_second_is_said_with_its_length() {
    let said = |sessions: &[Session]| tile_of(sessions, false).takeaway;
    assert!(said(&[running("a", 1_000.0)]).contains("the longest has run"));
    assert_eq!(said(&[running("a", 999.0)]), "1 session running, none blocked.");
    let incomplete = tile_of(&[running("a", 1_000.0)], true);
    assert_eq!(incomplete.status, TileStatus::Info);
    assert!(incomplete.takeaway.contains("lock visibility is incomplete"));
}

#[test]
fn the_three_longest_runs_are_listed() {
    let sessions = [running("a", 1.0), running("b", 4.0), running("c", 2.0), running("d", 3.0), running("e", 4.0)];
    let listed: Vec<_> = tile_of(&sessions, false).items.into_iter().map(|item| item.id).collect();
    assert_eq!(listed, ["b", "e", "d"]);
}

/// The sessions read later replace the tile that stood for them.
#[test]
fn live_sessions_replace_the_earlier_tile() {
    let mut dashboard = Dashboard {
        connection: "orders".into(),
        engine: culprit_check_kit::test_support::profile::ID,
        product: "Engine 1".into(),
        database: "orders".into(),
        environment: Environment::Production,
        report_id: "one".into(),
        taken_at: "2026-10-11T12:00:00Z".into(),
        coverage: None,
        headline: String::new(),
        attention: Vec::new(),
        tiles: vec![Tile::new(TileKey::Waits, TileStatus::Good, "Waits"), not_read(&PROFILE)],
    };
    without_now(&mut dashboard, "refused");
    let keys = |dashboard: &Dashboard| dashboard.tiles.iter().map(|tile| (tile.key, tile.status)).collect::<Vec<_>>();
    assert_eq!(keys(&dashboard), [(TileKey::Waits, TileStatus::Good), (TileKey::Now, TileStatus::Unavailable)]);
    dashboard.tiles.pop();
    without_now(&mut dashboard, "refused");
    assert_eq!(keys(&dashboard).len(), 2);
}

/// An incident's first question is what runs now. "Nothing" from a login that sees only itself sends people elsewhere.
#[test]
fn a_login_that_cannot_see_others_gives_least_counts_and_says_why() {
    let why = "The login reader can't see others.".into();
    let (hidden, sessions) = (session("h", "unknown", |_| {}), [running("a", 5.0), idle("b", 700_000.0)]);
    let sessions: Vec<_> = sessions.into_iter().chain([hidden]).collect();
    let counts = |tile: &Tile| tile.metrics.iter().map(|metric| metric.text.clone()).collect::<Vec<_>>();
    assert_eq!(counts(&tile_of(&sessions, false)), ["1", "0", "1", "1", "3"]);
    let tile = tile_for(&sessions, true, Some(&why));
    assert_eq!(counts(&tile), ["at least 1", "at least 0", "at least 1", "at least 1", "at least 3"]);
    assert!(tile.detail.unwrap().ends_with("The login reader can't see others."));
    let quiet = tile_for(&[], true, Some(&why));
    assert_eq!((quiet.status, quiet.metrics[0].value), (TileStatus::Info, None));
}
