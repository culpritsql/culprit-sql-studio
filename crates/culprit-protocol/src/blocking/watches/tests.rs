use super::*;
use crate::blocking::{EndedCase, ShortWaits, WaitCrowd, WatchMark};
use crate::{ActivityPopulation, diagnostic_scope::DiagnosticPopulation};
use culprit_model::{
    Counter, DatabaseIdentity, EngineId, MeasurementScope, NativeIdentity, SharedResourceIdentity, SharedResourceKind,
    coverage::{HiddenStart, UnplacedAnswer},
};

const ENGINE: EngineId = EngineId::from_static("fixture-first");

fn target() -> CollectionTarget {
    DatabaseIdentity::server(ENGINE, "orders", "db.example.test", 1000, None).into()
}

fn server(name: &str, run: &str) -> SourcePartition {
    let (namespace, native) = (NativeIdentity::new("deployment"), NativeIdentity::new(name));
    let member = SharedResourceIdentity { engine: ENGINE, kind: SharedResourceKind::Instance, namespace, native };
    SourcePartition::InstanceLocal { member: Some(member), epoch: Some(run.into()) }
}

/// The poll of this server at a minute of the day. `polls` tells it apart from its others.
fn poll(server: SourcePartition, minute: i64, polls: u32) -> PollWatch {
    let at = UtcInstant::parse("2026-12-30T00:00:00Z").unwrap().datetime() + chrono::TimeDelta::minutes(minute);
    PollWatch {
        scope_id: "a".repeat(64),
        partition: server,
        hides_its_start: false,
        at: UtcInstant::parse(&at.to_rfc3339()).unwrap(),
        reached: WatchMark { polls, covered_ms: Counter::new(0) },
        ended: Vec::<EndedCase>::new(),
        short: ShortWaits::default(),
        pausing: vec![],
        long: vec![],
        texts: vec![],
        spoken_for: vec![],
    }
}

fn polls_of(watches: &PollWatches, server: &SourcePartition) -> Option<u32> {
    watches.of(server).map(|watch| watch.reached.polls)
}

#[test]
fn a_poll_replaces_only_what_the_same_run_of_the_same_server_left() {
    let mut watches = PollWatches::default();
    let [primary, copy, restarted] = [server("one", "first"), server("two", "first"), server("one", "second")];
    for (minute, server) in [(0, &primary), (0, &copy), (1, &primary), (1, &restarted)] {
        assert!(!watches.keep(poll(server.clone(), minute, minute as u32 + 1)));
    }
    let left = [&primary, &copy, &restarted, &SourcePartition::Target].map(|server| polls_of(&watches, server));
    assert_eq!(left, [Some(2), Some(1), Some(2), None]);
    assert!(watches.is_valid_for(&target()));
}

/// A login can get the right to see the start of the server, or lose it. Its sessions stay the same ones.
#[test]
fn a_poll_that_hides_the_start_of_its_server_goes_on_from_the_others_and_they_from_it() {
    let hidden = |name: &str| {
        let SourcePartition::InstanceLocal { member, .. } = server(name, "") else { unreachable!() };
        SourcePartition::InstanceLocal { member, epoch: None }
    };
    let follows = |partition: &SourcePartition, minute, polls| PollWatch {
        hides_its_start: partition.native_epoch().is_none(),
        ..poll(partition.clone(), minute, polls)
    };
    let [known, unknown, other] = [server("one", "first"), hidden("one"), hidden("two")];
    for (before, after) in [(&known, &unknown), (&unknown, &known)] {
        let mut watches = PollWatches::from(follows(before, 0, 1));
        let next = [after, &other].map(|server| follows(server, 1, 2));
        assert_eq!(next.map(|poll| watches.of(&poll).map(|watch| watch.reached.polls)), [Some(1), None]);
        assert!(!watches.keep(follows(after, 1, 2)));
        assert_eq!(watches.of(&follows(before, 2, 3)).map(|watch| watch.reached.polls), Some(2));
        assert!(watches.iter().count() == 1 && watches.is_valid_for(&target()));

        let scope = "b".repeat(64);
        let taken = watches.of(after).unwrap().in_scope((before, &scope));
        assert_eq!((&taken.partition, &taken.scope_id, taken.reached.polls), (before, &scope, 2));
        assert_eq!(*watches.of(after).unwrap().in_scope((after, &scope)), follows(after, 1, 2), "the scope is its own");
    }

    // Nobody follows the sessions of a poll that only failed to say its run. It takes nothing from the known one.
    let mut watches = PollWatches::from(follows(&known, 0, 1));
    assert_eq!(polls_of(&watches, &unknown), None);
    assert!(!watches.keep(poll(unknown.clone(), 1, 7)));
    assert_eq!([&known, &unknown].map(|server| polls_of(&watches, server)), [Some(1), Some(7)]);
    assert!(!PollWatches::from(PollWatch { hides_its_start: true, ..poll(known, 0, 1) }).is_valid_for(&target()));
}

#[test]
fn a_server_that_nobody_polls_any_more_is_forgotten_after_a_day_without_a_word() {
    let [gone, polled] = [server("gone", "first"), server("polled", "first")];
    let mut watches = PollWatches::from(poll(gone.clone(), 0, 1));
    assert!(!watches.keep(poll(polled.clone(), REMEMBERED_HOURS * 60 - 1, 1)));
    assert_eq!(polls_of(&watches, &gone), Some(1));
    assert!(!watches.keep(poll(polled, REMEMBERED_HOURS * 60, 2)));
    assert_eq!(polls_of(&watches, &gone), None);
}

#[test]
fn with_too_many_servers_the_one_that_was_silent_for_longest_goes_and_a_polled_one_not_silently() {
    let of = |number: usize| server(&number.to_string(), "first");
    let full = |minute| {
        let mut watches = PollWatches::default();
        assert!(!(0..MAX_WATCHES).any(|number| watches.keep(poll(of(number), minute, 1))));
        watches
    };
    for (silent, forgot) in [(STILL_POLLED_MINUTES - 1, true), (STILL_POLLED_MINUTES, false)] {
        let mut watches = full(0);
        assert!(!watches.keep(poll(of(0), silent, 2)), "it has a place");
        assert_eq!(watches.keep(poll(of(MAX_WATCHES), silent, 1)), forgot);
        assert_eq!((polls_of(&watches, &of(0)), polls_of(&watches, &of(1))), (Some(2), None));
        assert_eq!(watches.iter().count(), MAX_WATCHES);
        assert!(watches.is_valid_for(&target()));
    }
}

#[test]
fn a_poll_that_leaves_much_takes_the_room_of_others_and_never_its_own() {
    let large = |name: &str, bytes: usize| {
        let mut watch = poll(server(name, "first"), 0, 1);
        let crowd = WaitCrowd { trouble: "x".repeat(bytes), at: watch.at.clone() };
        watch.short.crowds.push(crowd);
        watch
    };
    let mut watches = PollWatches::from(large("one", MAX_WATCHES_BYTES / 2));
    assert!(!watches.keep(large("two", MAX_WATCHES_BYTES / 4)));
    assert!(watches.keep(large("three", MAX_WATCHES_BYTES / 2)), "the first one is still polled");
    let names = ["one", "two", "three"].map(|name| polls_of(&watches, &server(name, "first")).is_some());
    assert_eq!(names, [false, true, true]);
    assert!(watches.keep(large("four", 2 * MAX_WATCHES_BYTES)));
    assert_eq!(watches.iter().count(), 1);
}

#[test]
fn a_checkpoint_has_one_memory_for_each_server_of_its_own_engine() {
    let one = poll(server("one", "first"), 0, 1);
    assert!(PollWatches(vec![one.clone(), poll(server("one", "second"), 0, 1)]).is_valid_for(&target()));
    assert!(!PollWatches(vec![one.clone(), one.clone()]).is_valid_for(&target()));
    let elsewhere = DatabaseIdentity::server(EngineId::from_static("fixture-second"), "orders", "db", 1000, None);
    assert!(!PollWatches::from(one).is_valid_for(&elsewhere.into()));
    let never_polled = poll(SourcePartition::Target, 0, 0);
    assert!(!PollWatches::from(never_polled).is_valid_for(&target()));
}

/// The scope of a poll says the same as the poll itself, and the next poll looks for the last one with its scope.
#[test]
fn a_poll_that_hides_the_start_finds_what_the_last_one_left_by_its_scope() {
    let SourcePartition::InstanceLocal { member, .. } = server("one", "") else { unreachable!() };
    let answer = UnplacedAnswer::new("started_at", None).needs("SEE THE START");
    let scope = |hidden_start| DiagnosticScope::<()> {
        target: target(),
        partition: SourcePartition::InstanceLocal { member: member.clone(), epoch: None },
        source: "activity".into(),
        population: DiagnosticPopulation::Activity { population: ActivityPopulation::ClientBackends },
        measurement_scope: MeasurementScope::Server,
        native_epoch: None,
        only_writer: false,
        hidden_start,
    };
    let watches = PollWatches::from(poll(server("one", "first"), 0, 7));
    let hides = scope(Some(Box::new(HiddenStart { answer, ran_since: None })));
    assert_eq!(watches.of(&hides).map(|watch| watch.reached.polls), Some(7), "the waits go on without a second alarm");
    assert_eq!(watches.of(&scope(None)), None, "nobody said that its sessions can be followed");
}

/// The job of last night began at the same time, or an hour off when the clocks changed in between.
#[test]
fn a_nightly_job_is_known_the_next_night_and_not_two_nights_later() {
    const DAY: i64 = 24 * 60;
    let [asleep, busy] = [server("asleep", "first"), server("busy", "first")];
    for (minutes, known) in [(DAY, true), (DAY + 45, true), (2 * DAY, false)] {
        let mut watches = PollWatches::from(poll(asleep.clone(), 0, 1));
        assert!(!watches.keep(poll(busy.clone(), minutes, 1)));
        assert_eq!(polls_of(&watches, &asleep).is_some(), known, "after {minutes} minutes");
    }
}

/// Copies that come and go get a new name each time. A checkpoint holds what they left, and it's written with each poll.
#[test]
fn a_hundred_servers_do_not_all_stay_in_one_checkpoint() {
    let of = |number: i64| server(&number.to_string(), "first");
    let mut watches = PollWatches::default();
    for number in 0..100 {
        watches.keep(poll(of(number), number / 10, 1));
    }
    let left = |numbers: std::ops::Range<i64>| numbers.filter(|&number| polls_of(&watches, &of(number)).is_some());
    assert_eq!(left(50..100).count(), 50, "a database with fifty copies loses none of them");
    assert_eq!(left(0..30).count(), 0);
}

/// Somebody reads that a server was forgotten and that the next waits on it can look new. That's only right about one that
/// is still polled, and a server that was switched off half an hour ago isn't.
#[test]
fn only_a_server_that_was_polled_minutes_ago_is_named_as_forgotten() {
    let of = |number: usize| server(&number.to_string(), "first");
    for (silent, forgot) in [(5, true), (30, false)] {
        let mut watches = PollWatches::default();
        assert!(!(0..MAX_WATCHES).any(|number| watches.keep(poll(of(number), 0, 1))));
        assert_eq!(watches.keep(poll(of(MAX_WATCHES), silent, 1)), forgot, "silent for {silent} minutes");
    }
}

/// The collector keeps half a megabyte free for it. More would push incidents out of the checkpoint.
#[test]
fn what_all_servers_leave_together_takes_less_than_half_a_megabyte() {
    let mut watches = PollWatches::default();
    for number in 0..60 {
        let mut watch = poll(server(&number.to_string(), "first"), 0, 1);
        let crowd = WaitCrowd { trouble: "x".repeat(16 * 1024), at: watch.at.clone() };
        watch.short.crowds.push(crowd);
        watches.keep(watch);
    }
    let bytes = serde_json::to_vec(&watches).unwrap().len();
    assert!((256 * 1024..512 * 1024).contains(&bytes), "{bytes} bytes");
}
