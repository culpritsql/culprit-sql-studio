use super::*;

const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(60 * 60);
const DATABASE: &str = "database";

/// Reads of one database over a few connections.
#[derive(Default)]
struct Fleet {
    servers: Servers,
    now: Duration,
}

impl Fleet {
    fn reaches(&mut self, (target, turn): (&str, Option<&Turn>), server: &str, now: Duration) {
        self.now = now;
        self.servers.reached((target, turn), DATABASE.into(), server.into(), now);
    }
    fn answers(&mut self, (target, every): (&str, Duration), server: &str, now: Duration) {
        self.reaches((target, Some(&Turn::every("poll", every))), server, now);
    }
    fn fails(&mut self, (target, every): (&str, Duration), now: Duration) {
        self.now = now;
        self.servers.missed(target, &Turn::every("poll", every), now);
    }
    fn readers(&self, targets: &[&str]) -> Readers {
        Readers { targets: targets.iter().map(|target| target.to_string()).collect(), now: self.now }
    }
    fn is_due(&self, targets: &[&str]) -> bool {
        self.servers.is_due(DATABASE, &self.readers(targets))
    }
    /// Since which minute nobody has read this server, if that has been long enough.
    fn unread(&self, targets: &[&str], server: &str) -> Option<u64> {
        let since = self.servers.unread_since((DATABASE, &self.readers(targets)), server);
        assert!(since.is_none() || self.is_due(targets));
        since.map(|since| since.as_secs() / 60)
    }
    fn settle(&mut self, targets: &[&str]) {
        let readers = self.readers(targets);
        self.servers.settle(DATABASE, &readers);
    }
}

const ONE: (&str, Duration) = ("one", MINUTE);
const OFTEN: (&str, Duration) = ("often", MINUTE);
const SELDOM: (&str, Duration) = ("seldom", Duration::from_secs(2 * 60 * 60));

#[test]
fn after_a_failover_on_one_connection_the_old_server_has_an_hour() {
    let mut fleet = Fleet::default();
    let unread = |fleet: &Fleet, server| fleet.unread(&["one"], server);
    fleet.answers(ONE, "a", MINUTE * 10);
    fleet.answers(ONE, "b", MINUTE * 11);
    fleet.answers(ONE, "b", MINUTE * 70);
    assert_eq!((unread(&fleet, "a"), unread(&fleet, "b")), (None, None), "59 minutes");
    fleet.answers(ONE, "b", MINUTE * 71);
    assert_eq!((unread(&fleet, "a"), unread(&fleet, "b")), (Some(11), None));

    // It answers again.
    fleet.answers(ONE, "a", MINUTE * 72);
    assert_eq!((unread(&fleet, "a"), unread(&fleet, "b")), (None, None));
    fleet.answers(ONE, "b", MINUTE * 73);
    fleet.answers(ONE, "b", MINUTE * 132);
    assert_eq!(unread(&fleet, "a"), None, "it begins anew");
}

/// Nobody answered in between, so nobody could have seen the first one either.
#[test]
fn a_time_without_any_answer_ends_nothing() {
    let mut fleet = Fleet::default();
    fleet.answers(ONE, "a", Duration::ZERO);
    for hour in 1..5 {
        fleet.fails(ONE, HOUR * hour);
    }
    assert_eq!(fleet.unread(&["one"], "a"), None);
    fleet.answers(ONE, "b", HOUR * 5);
    assert_eq!(fleet.unread(&["one"], "a"), None);
    fleet.answers(ONE, "b", HOUR * 6);
    assert_eq!(fleet.unread(&["one"], "a"), Some(300));
}

/// One server is read every two hours, the other one every minute.
#[test]
fn a_server_that_is_seldom_read_keeps_its_incidents_until_two_planned_reads_missed_it() {
    let mut fleet = Fleet::default();
    let both = ["seldom", "often"];
    fleet.answers(SELDOM, "a", Duration::ZERO);
    fleet.answers(OFTEN, "b", MINUTE);
    fleet.answers(OFTEN, "b", MINUTE * 90);
    assert_eq!(fleet.unread(&both, "a"), None, "its next read isn't due yet");
    fleet.answers(SELDOM, "a", HOUR * 2);

    // Its reads fail from now on. Each one is tried again soon, and only the second one that is due shows more.
    fleet.answers(OFTEN, "b", HOUR * 2 + MINUTE);
    for minute in [0, 5, 15] {
        fleet.fails(SELDOM, HOUR * 4 + MINUTE * minute);
    }
    fleet.answers(OFTEN, "b", HOUR * 5);
    assert_eq!(fleet.unread(&both, "a"), None, "one read was due");
    fleet.fails(SELDOM, HOUR * 6);
    fleet.answers(OFTEN, "b", HOUR * 6 + MINUTE);
    assert_eq!(fleet.unread(&both, "a"), Some(121));
}

/// A name that leads to any copy brings another one with each read.
#[test]
fn one_read_that_came_to_another_copy_ends_nothing() {
    let mut fleet = Fleet::default();
    let both = ["seldom", "often"];
    fleet.answers(SELDOM, "a", Duration::ZERO);
    fleet.answers(OFTEN, "b", MINUTE);
    for (hour, server) in [(2, "b"), (4, "a"), (6, "b")] {
        fleet.answers(SELDOM, server, HOUR * hour);
        fleet.answers(OFTEN, "b", HOUR * hour + HOUR);
        assert_eq!(fleet.unread(&both, "a"), None, "{hour}");
    }
    fleet.answers(SELDOM, "b", HOUR * 8);
    assert_eq!(fleet.unread(&both, "a"), Some(300), "since the first answer of the other one after its own");
}

/// Its pool rests, so no read fails. That says nothing about the server.
#[test]
fn a_server_whose_connection_rests_keeps_its_incidents() {
    let mut fleet = Fleet::default();
    fleet.answers(("resting", MINUTE), "a", Duration::ZERO);
    fleet.answers(OFTEN, "b", MINUTE);
    fleet.answers(OFTEN, "b", HOUR * 10);
    assert_eq!(fleet.unread(&["resting", "often"], "a"), None);
    assert_eq!(fleet.unread(&["often"], "a"), Some(1), "nobody has the other connection any more");
}

/// The poll fails for a reason of its own, and the catalog read of its connection still reaches the server.
#[test]
fn a_read_that_fails_while_another_one_works_says_nothing_about_the_server() {
    let mut fleet = Fleet::default();
    let both = ["one", "often"];
    let catalog = Turn::every("catalog", HOUR * 2);
    fleet.answers(ONE, "a", Duration::ZERO);
    for minute in 1..5 {
        fleet.fails(ONE, MINUTE * minute);
    }
    fleet.reaches(("one", Some(&catalog)), "a", MINUTE * 5);
    for minute in 6..100 {
        fleet.fails(ONE, MINUTE * minute);
        fleet.answers(OFTEN, "b", MINUTE * minute);
    }
    assert_eq!(fleet.unread(&both, "a"), None, "the catalog read may still come");

    // The poll had its answer in between, so its next failures count again.
    fleet.answers(ONE, "a", MINUTE * 100);
    for minute in 101..=161 {
        fleet.fails(ONE, MINUTE * minute);
        fleet.answers(OFTEN, "b", MINUTE * minute);
    }
    assert_eq!(fleet.unread(&both, "a"), Some(101));
}

/// The collector was started again after the failover. It only knows the server that answers now.
#[test]
fn a_server_that_never_answered_this_collector_waits_for_every_connection_and_is_looked_for_once() {
    let mut fleet = Fleet::default();
    fleet.answers(ONE, "b", MINUTE);
    assert!(!fleet.is_due(&["one"]));
    fleet.answers(ONE, "b", MINUTE * 61);
    assert_eq!(fleet.unread(&["one"], "a"), Some(1));
    assert_eq!(fleet.unread(&["one", "seldom"], "a"), None, "that one had no read yet");
    fleet.settle(&["one", "seldom"]);
    assert_eq!(fleet.unread(&["one"], "a"), Some(1), "nobody has looked for its incidents");
    fleet.settle(&["one"]);
    assert!(!fleet.is_due(&["one"]));
    assert_eq!(fleet.unread(&["one"], "a"), None);

    fleet.answers(ONE, "c", MINUTE * 62);
    fleet.answers(ONE, "c", MINUTE * 121);
    assert!(!fleet.is_due(&["one"]));
    fleet.answers(ONE, "c", MINUTE * 122);
    assert_eq!(fleet.unread(&["one"], "b"), Some(62));
}

/// Only a planned read shows that a connection leads elsewhere, but an answer to a question shows that it still works.
#[test]
fn a_question_counts_as_an_answer_and_misses_nobody() {
    let mut fleet = Fleet::default();
    let asks = |fleet: &mut Fleet, server: &str, now| fleet.reaches(("one", None), server, now);
    fleet.answers(ONE, "a", Duration::ZERO);
    for minute in 1..=70 {
        asks(&mut fleet, "b", MINUTE * minute);
    }
    assert_eq!(fleet.unread(&["one"], "a"), None);
    asks(&mut fleet, "a", MINUTE * 71);
    fleet.answers(ONE, "b", MINUTE * 72);
    fleet.answers(ONE, "b", MINUTE * 131);
    assert_eq!(fleet.unread(&["one"], "a"), None);
    fleet.answers(ONE, "b", MINUTE * 132);
    assert_eq!(fleet.unread(&["one"], "a"), Some(72));
}
