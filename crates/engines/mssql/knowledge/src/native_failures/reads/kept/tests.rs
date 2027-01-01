//! What a collector sees that reads a busy server every five minutes. The server returns one event in 12 ms, so a read has
//! time for about 40 of them, whatever is in the files.
use super::super::{SystemHealthEventTarget, XelEventBatch, bounded_budget};
use super::*;
use crate::event_files::histories::{brief, none_goes_wrong};
use crate::event_files::played::{FileServer, Finds, Happened, Kind, Meanwhile, at, shown};
use crate::event_files::walk::Compares;
use chrono::TimeDelta;
use culprit_mssql_portable::plan::MssqlExtendedEventKind;
use culprit_protocol::CollectionBudget;
use std::{ops::Range, time::Duration};

const NOON: &str = "2026-10-11T12:00:00Z";

/// The name of an event and when it happened. That says which one it is, as long as no two are written alike.
type Seen = (DateTime<Utc>, usize);

struct Polls {
    server: FileServer,
    kept: List,
    room: Room,
    /// How long the longest read took, and the most that one read asked the files and got from the server.
    longest: Duration,
    most_questions: usize,
    most_bytes: usize,
    /// When the last read began, and what was in the files then.
    asked_at: DateTime<Utc>,
    there: Vec<Seen>,
    /// SQL Server writes an event two minutes after it happened at the latest. So nothing older than this comes any more.
    earliest: DateTime<Utc>,
}

impl Polls {
    fn of(server: FileServer) -> Self {
        let room = Room::of(&bounded_budget(&CollectionBudget::ordinary_read()));
        Self {
            server,
            kept: List::default(),
            room,
            longest: Duration::ZERO,
            most_questions: 0,
            most_bytes: 0,
            asked_at: DateTime::<Utc>::MIN_UTC,
            there: Vec::new(),
            earliest: DateTime::<Utc>::MIN_UTC,
        }
    }

    /// Whatever is in the files, one read asks for no more than its budget has.
    async fn try_read(&mut self) -> Result<XelEventBatch> {
        let (began, so_far) = (self.server.now(), self.server.so_far());
        (self.asked_at, self.there) = (self.server.now, self.happened());
        let target = SystemHealthEventTarget::read(&mut self.server).await?;
        let batch = target.failures(&mut self.server, self.room, &mut self.kept).await;
        self.longest = self.longest.max(self.server.now() - began);
        let read = self.server.one_read(so_far, self.room.steps, self.room.all_answers_bytes);
        let (questions, bytes) = read.unwrap_or_else(|why| panic!("{why} {}", self.trail()));
        self.most_questions = self.most_questions.max(questions);
        self.most_bytes = self.most_bytes.max(bytes);
        batch
    }

    /// One read, and whatever it says has to be true.
    async fn read(&mut self) -> XelEventBatch {
        let batch = self.try_read().await.unwrap();
        self.check(&batch);
        batch
    }

    fn check(&mut self, batch: &XelEventBatch) {
        self.earliest = self.server.now - TimeDelta::minutes(2);
        let (listed, happened, removed) = (seen(batch), self.happened(), self.seen_as(FileServer::removed));
        assert!(listed.is_sorted(), "{listed:?}");
        // All of them are in the order of time.
        let times =
            |all: &[Seen], event: &Seen| all.partition_point(|it| it <= event) - all.partition_point(|it| it < event);
        for event in &listed {
            let written = times(&happened, event) + times(&removed, event);
            assert!(times(&listed, event) <= written, "listed twice: {event:?}");
        }
        let whole = self.whole(batch);
        // What SQL Server writes while a read lists the files is for the next one.
        for event in self.there.iter().filter(|(at, _)| whole.contains(at)) {
            let is_listed = times(&listed, event) >= times(&self.there, event);
            assert!(
                is_listed,
                "it says that it has everything of {whole:?}, but not {event:?}: {:?} {}",
                batch.unread,
                self.trail()
            );
        }
    }

    /// The time of which this answer says that it has everything.
    fn whole(&self, batch: &XelEventBatch) -> Range<DateTime<Utc>> {
        let since = |time: Option<&String>| time.map_or(DateTime::<Utc>::MIN_UTC, |time| at(time));
        match &batch.unread {
            // No answer speaks of what happens after its read began.
            None => since(None)..self.asked_at + TimeDelta::milliseconds(1),
            // It can't speak of what is later than its own clock. That is only there after somebody set the clock back.
            Some(UnreadLog::Before { time }) => at(time)..self.asked_at,
            Some(UnreadLog::Newest { after, before, .. }) => since(before.as_ref())..since(after.as_ref()),
            Some(other) => panic!("{other:?}"),
        }
    }

    /// What is in the files.
    fn happened(&self) -> Vec<Seen> {
        self.seen_as(FileServer::happened)
    }

    fn seen_as<'a>(&'a self, events: impl Fn(&'a FileServer, &str) -> Vec<&'a Happened>) -> Vec<Seen> {
        let names = FAILURES.iter().enumerate();
        let of = |(name, id): (usize, &&str)| events(&self.server, id).into_iter().map(move |it| (shown(it.at), name));
        let mut all: Vec<_> = names.flat_map(of).collect();
        all.sort();
        all
    }

    fn newest(&self) -> Vec<Seen> {
        let all = self.happened();
        all[all.len().saturating_sub(self.room.events)..].to_vec()
    }

    /// How many reads it takes until the newest failure is in the answer.
    async fn reads_until_the_newest(&mut self) -> usize {
        for reads in 1..=50 {
            let newest = self.server.newest(&FAILURES).map(|it| (shown(it.at), name_of(it)));
            let batch = self.read().await;
            if newest.is_none_or(|newest| self.is_there(&batch, &newest)) {
                return reads;
            }
            self.server.wait(TimeDelta::minutes(5));
        }
        panic!("the newest failure never comes: {}", self.trail())
    }

    /// Whatever these answers say has to be true.
    async fn reads_for_hours(&mut self) {
        for _ in 0..10 {
            self.read().await;
            self.server.wait(TimeDelta::minutes(20));
        }
    }

    /// How many more it takes until the list has everything that it can have.
    async fn reads_until_whole(&mut self) -> usize {
        for reads in 0..=60 {
            let batch = self.read().await;
            if self.missing(&batch).is_empty() {
                return reads;
            }
            self.server.wait(TimeDelta::minutes(5));
        }
        let batch = self.read().await;
        panic!("the list never gets whole, {:?} are missing: {}", self.missing(&batch), self.trail())
    }

    /// The newest failures that the list should have but lacks.
    fn missing(&self, batch: &XelEventBatch) -> Vec<Seen> {
        self.newest().into_iter().filter(|event| !self.is_there(batch, event)).collect()
    }

    /// After somebody set the clock back, the list can also be full with failures whose times are later.
    fn is_there(&self, batch: &XelEventBatch, event: &Seen) -> bool {
        let listed = seen(batch);
        let is_full = listed.len() == self.room.events;
        listed.contains(event) || is_full && listed.first().is_some_and(|it| event < it) || self.can_lack(batch, event)
    }

    /// In some hours a read can't ask for a shorter time. So if a block has more failures than a step has time for, the last
    /// ones of it never come. The answer has to say that they can be missing.
    fn can_lack(&self, batch: &XelEventBatch, event: &Seen) -> bool {
        const IN_ONE_STEP: usize = 50;
        let has_no_value = self.server.finds == Finds::ByBits && Compares::Bits.border(event.0, true) != event.0;
        let place = self.server.place_in_its_block(FAILURES[event.1], event.0);
        has_no_value && place > IN_ONE_STEP && !self.whole(batch).contains(&event.0)
    }

    /// Of how many kinds dozens of failures came in the ten minutes before the newest one.
    fn floods(&self) -> usize {
        let happened = self.happened();
        let Some(&(newest, _)) = happened.last() else { return 0 };
        let is_recent = |at: DateTime<Utc>| newest - at < TimeDelta::minutes(10);
        let recent = |kind| happened.iter().filter(|(at, name)| *name == kind && is_recent(*at)).count();
        (0..FAILURES.len()).filter(|kind| recent(*kind) > 20).count()
    }

    /// The last questions, for whoever has to find out what went wrong.
    fn trail(&self) -> String {
        let asked = self.server.asked.iter().rev().take(24).rev().map(|it| format!("\n  {it}"));
        let walks = self.kept.walks.iter().map(|walk| format!("\n  {}", brief(walk)));
        format!("{:?}{}", self.kept.learned, walks.chain(asked).collect::<String>())
    }
}

fn seen(batch: &XelEventBatch) -> Vec<Seen> {
    let events = batch.observations.iter().map(|event| {
        let name = match event.kind {
            MssqlExtendedEventKind::ErrorReported { .. } => 0,
            MssqlExtendedEventKind::Attention { .. } => 1,
            _ => 2,
        };
        (at(event.timestamp_utc.as_deref().unwrap()), name)
    });
    events.collect()
}

fn name_of(event: &Happened) -> usize {
    FAILURES.iter().position(|name| *name == event.name).unwrap()
}

fn event(name: usize, at: DateTime<Utc>) -> Happened {
    match name {
        0 => Happened::error(at, 1222),
        1 => Happened::attention(at, "SELECT 1"),
        _ => Happened::deadlock(at, "SELECT 1"),
    }
}

/// So many failures in the time that ends now, in blocks of so many.
fn fail(server: &mut FileServer, names: &[usize], during: TimeDelta, times: i32, in_a_block: usize) {
    let since = server.now - during;
    fail_since(server, names, since, times, in_a_block);
}

fn fail_since(server: &mut FileServer, names: &[usize], since: DateTime<Utc>, times: i32, in_a_block: usize) {
    let during = server.now - since;
    let events: Vec<_> = (1..=times)
        .map(|nth| event(names[nth as usize % names.len()], server.now - during * (times - nth) / times))
        .collect();
    for block in events.chunks(in_a_block) {
        server.write(block.to_vec());
    }
}

fn failures_since(kind: usize, since: DateTime<Utc>, until: DateTime<Utc>, times: i32) -> Vec<Happened> {
    (1..=times).map(|nth| event(kind, until - (until - since) * (times - nth) / times)).collect()
}

fn quiet(server: &mut FileServer) {
    // One failure in three hours for half a year, each written on its own.
    fail(server, &[0], TimeDelta::days(180), 1_500, 1);
}

fn flooded(server: &mut FileServer) {
    fail(server, &[0], TimeDelta::minutes(4), 40_000, 300);
}

type Named = (&'static str, fn(&mut FileServer));

const HISTORIES: [Named; 6] = [
    ("nothing", |_| {}),
    ("many small blocks", quiet),
    ("flooded", flooded),
    ("both", |server| {
        quiet(server);
        flooded(server);
    }),
    ("three kinds at once", |server| fail(server, &[0, 1, 2], TimeDelta::minutes(30), 60_000, 300)),
    ("full files", |server| {
        for _ in 0..4 {
            server.begin_file();
            server.wait(TimeDelta::hours(6));
            fail(server, &[0, 1], TimeDelta::hours(5), 10_000, 100);
        }
        server.begin_file();
    }),
];

/// After a restart, a server can have files with the same names, so a list from before says nothing about them.
#[test]
fn a_list_is_kept_for_one_run_of_a_server_only() {
    let kept = KeptFailures::default();
    assert_eq!(kept.of("this run").turns, 0);
    kept.keep("this run", List { turns: 7, ..List::default() });
    assert_eq!((kept.of("this run").turns, kept.of("the next run").turns), (7, 0));
}

#[tokio::test]
async fn a_failure_that_happens_now_is_in_the_answer_after_two_reads_at_most() {
    for (history, write) in HISTORIES {
        for begins_with_it in [true, false] {
            let mut polls = Polls::of(FileServer::new(NOON));
            if begins_with_it {
                write(&mut polls.server);
            }
            for poll in 0..6 {
                if poll == 2 && !begins_with_it {
                    write(&mut polls.server);
                }
                for name in 0..FAILURES.len() {
                    polls.server.wait(TimeDelta::seconds(5));
                    let now = polls.server.now;
                    polls.server.write(vec![event(name, now)]);
                }
                let reads = polls.reads_until_the_newest().await;
                assert!(reads <= 2, "{history}: {reads} reads, poll {poll}");
                polls.server.wait(TimeDelta::minutes(5));
            }
            assert!(polls.server.asked.iter().all(|asked| asked.was_in_time), "{history}");
            assert!(polls.longest <= Duration::from_secs(1), "{history}: {:?}", polls.longest);
            let more = polls.reads_until_whole().await;
            println!("{history} {begins_with_it}: whole after {more} more reads");
        }
    }
}

/// Somebody measured with `dev/measure_investigations.py` what these questions cost and approved it, so other ones have to be
/// measured again. Each number is one read: the first ones of a new collector, and those after a failure every five minutes.
#[tokio::test]
async fn the_read_asks_as_often_as_when_its_cost_was_approved() {
    let mut asked = Vec::new();
    for (history, write) in HISTORIES {
        let mut polls = Polls::of(FileServer::new(NOON));
        write(&mut polls.server);
        let mut questions = Vec::new();
        for _ in 0..5 {
            let (before, _) = polls.server.so_far();
            polls.read().await;
            questions.push(polls.server.so_far().0 - before);
            polls.server.wait(TimeDelta::minutes(5));
            let now = polls.server.now;
            polls.server.write(vec![event(0, now)]);
            polls.server.wait(TimeDelta::seconds(5));
        }
        asked.push((history, questions));
    }
    let measured = [
        ("nothing", [3, 3, 3, 3, 3]),
        ("many small blocks", [9, 8, 6, 5, 6]),
        ("flooded", [8, 7, 6, 7, 6]),
        ("both", [7, 7, 7, 7, 7]),
        ("three kinds at once", [6, 8, 8, 7, 8]),
        ("full files", [8, 8, 8, 8, 8]),
    ];
    assert_eq!(asked, measured.map(|(history, questions)| (history, questions.to_vec())));
}

#[tokio::test]
async fn a_flood_that_goes_on_never_hides_its_newest_failures_for_two_reads() {
    for names in [&[0][..], &[0, 1, 2]] {
        for a_second in [1, 10, 200] {
            let mut polls = Polls::of(FileServer::new(NOON));
            for poll in 0..12 {
                fail(&mut polls.server, names, TimeDelta::minutes(5), 300 * a_second, 300);
                let reads = polls.reads_until_the_newest().await;
                assert!(reads <= 2, "{names:?} {a_second}: {reads} reads, poll {poll}");
                polls.server.wait(TimeDelta::minutes(5));
            }
            assert!(polls.server.asked.iter().all(|asked| asked.was_in_time));
            polls.reads_until_whole().await;
        }
    }
}

/// Beside its other work a server can take a second for a few events. What a read got until then counts, so the next one
/// goes on from there, and the list still gets whole.
#[tokio::test]
async fn slow_steps_only_cost_themselves_and_no_read_fails() {
    for (opening, returning, is_hopeless) in
        [(200, 40, false), (400, 60, false), (60, 150, false), (700, 30, true), (900, 20, true)]
    {
        let mut server = FileServer::new(NOON);
        fail(&mut server, &[0, 1, 2], TimeDelta::hours(2), 60, 5);
        let mut polls = Polls::of(server);
        (polls.server.opening, polls.server.returning) =
            (Duration::from_millis(opening), Duration::from_millis(returning));
        let newest = polls.reads_until_the_newest().await;
        if is_hopeless {
            // Each read has time for one question, and there are three kinds. It still never fails, and gets the newest.
            for _ in 0..20 {
                polls.server.wait(TimeDelta::minutes(5));
                polls.read().await;
            }
        } else {
            let whole = polls.reads_until_whole().await;
            println!("{opening} + {returning}: newest after {newest} reads, whole after {whole} more");
        }
        assert!(newest <= 6, "{opening} + {returning}: {newest}");
        // One read also asks two questions to learn how the server compares a time.
        assert!(polls.longest <= Duration::from_secs(3), "{:?}", polls.longest);
    }
}

/// The step that runs out of time says that the server needs long for each failure. In the quiet hours before that there is
/// nothing to wait for, so the next read goes through them in a few steps.
#[tokio::test]
async fn a_step_without_time_does_not_make_the_quiet_hours_long() {
    let mut server = FileServer::new(NOON);
    fail(&mut server, &[0], TimeDelta::minutes(1), 40, 1);
    server.wait(TimeDelta::hours(3));
    let mut polls = Polls::of(server);
    polls.server.returning = Duration::from_millis(1_100);
    for _ in 0..3 {
        polls.read().await;
        polls.server.wait(TimeDelta::minutes(5));
    }
    polls.server.returning = Duration::from_millis(12);
    let newest = polls.reads_until_the_newest().await;
    assert!(newest <= 4, "{newest}");
    let whole = polls.reads_until_whole().await;
    println!("after steps without time: newest after {newest} reads, whole after {whole} more");
}

/// A failover or a network that is gone ends hundreds of sessions at once. Those failures are in one block and a few
/// milliseconds, and nothing comes after them.
#[tokio::test]
async fn many_failures_at_once_are_found_in_a_few_reads() {
    let mut slow = Vec::new();
    for spread in [5, 50, 500, 5_000] {
        for times in [50, 120, 200, 400] {
            for (after, kinds) in [(0, 1), (1, 1), (30, 1), (0, 3), (30, 3)] {
                let mut server = FileServer::new(NOON);
                let burst = server.now - TimeDelta::minutes(20);
                let failures = |kind| {
                    let at_once = failures_since(kind, burst, burst + TimeDelta::milliseconds(spread), times);
                    let since = burst + TimeDelta::seconds(20);
                    [at_once, failures_since(kind, since, burst + TimeDelta::minutes(5), after)].concat()
                };
                let mut failures: Vec<_> = (0..kinds).flat_map(failures).collect();
                failures.sort_by_key(|event| event.at);
                server.write(failures);
                let mut polls = Polls::of(server);
                let newest = polls.reads_until_the_newest().await;
                let whole = polls.reads_until_whole().await;
                println!(
                    "{kinds} x {times} in {spread} ms and {after}: newest after {newest} reads, whole after {whole} more"
                );
                if newest > reads_for(kinds) {
                    slow.push((kinds, times, spread, after, newest));
                }
            }
        }
    }
    assert!(
        slow.is_empty(),
        "the kinds, how many failures of each, in how many ms, how many later, the reads: {slow:?}"
    );
}

/// After so many reads the newest failure is in the answer. Each kind needs a question of its own, so in floods of several
/// kinds at the same time each of them gets fewer steps in a read.
const fn reads_for(floods: usize) -> usize {
    if floods > 1 { 7 } else { 4 }
}

/// The flood ended a minute ago. A read only looks if it goes on for so long, so it has time for several of those looks.
#[tokio::test]
async fn the_end_of_a_flood_is_found_with_a_few_short_looks() {
    for (times, in_a_block) in [(40_000, 300), (4_000, 70)] {
        let mut polls = Polls::of(FileServer::new(NOON));
        fail(&mut polls.server, &[0], TimeDelta::minutes(4), times, in_a_block);
        polls.server.wait(TimeDelta::minutes(1));
        let newest = polls.reads_until_the_newest().await;
        assert!(newest <= reads_for(1), "{times}: {newest} reads {}", polls.trail());
    }
}

/// Each read asks for the newest failures of each kind before it comes to the older ones. If only a read that does nothing
/// else had enough time for those, they would wait for good.
#[tokio::test]
async fn older_failures_never_wait_for_a_read_that_has_nothing_else_to_do() {
    for opening in [60, 120, 180] {
        for times in [100, 200, 400] {
            let mut polls = Polls::of(FileServer::new(NOON));
            polls.server.opening = Duration::from_millis(opening);
            fail(&mut polls.server, &[0], TimeDelta::minutes(4), times, 1_000);
            let newest = polls.reads_until_the_newest().await;
            let whole = polls.reads_until_whole().await;
            println!("{times} with {opening}: newest after {newest} reads, whole after {whole} more");
        }
    }
}

/// More failures of one moment than a step has time for: a time can't tell them apart, only their place in the file can.
#[tokio::test]
async fn failures_of_one_moment_and_one_block_come_once_each() {
    for (before, at_once, after) in [(0, 40, 0), (3, 40, 3), (400, 40, 0), (400, 35, 400), (0, 60, 400)] {
        for in_a_block in [20, 60, 1_000] {
            let mut server = FileServer::new(NOON);
            let burst = server.now - TimeDelta::minutes(20);
            let ago = |nth: i32| TimeDelta::seconds(nth.into());
            let events: Vec<_> = (1..=before)
                .rev()
                .map(|nth| burst - ago(nth))
                .chain((0..at_once).map(|_| burst))
                .chain((1..=after).map(|nth| burst + ago(nth)))
                .map(|at| event(0, at))
                .collect();
            for block in events.chunks(in_a_block) {
                server.write(block.to_vec());
            }
            let mut polls = Polls::of(server);
            let newest = polls.reads_until_the_newest().await;
            let whole = polls.reads_until_whole().await;
            assert!(newest <= 5, "{before} {at_once} {after} in {in_a_block}: {newest} reads");
            println!("{before} {at_once} {after} in {in_a_block}: whole after {whole} more reads");
        }
    }
}

/// SQL Server shows whole milliseconds, and a fast one writes more failures in one of them than the list has room for. Nobody
/// can say which of them are missing, so none of that millisecond counts as complete. The newest are listed all the same,
/// no read asks for the others, and the next failure is complete.
#[tokio::test]
async fn a_millisecond_with_more_failures_than_there_is_room_for_is_listed_and_never_called_complete() {
    for finds in [Finds::ByBits, Finds::ByTime] {
        for (at_once, complete, with_the_next) in [(127, 127, 128), (128, 128, 1), (129, 0, 1), (155, 0, 1)] {
            let mut server = FileServer::new(NOON);
            let last = server.now;
            server.wait(TimeDelta::seconds(1));
            // As a machine on which SQL Server wrote 155 failures in a millisecond.
            (server.finds, server.opening, server.returning) =
                (finds, Duration::from_millis(5), Duration::from_micros(30));
            let mut flood =
                failures_since(0, last - TimeDelta::milliseconds(40), last - TimeDelta::microseconds(9), 3_000);
            flood.extend((0..at_once).map(|nth| event(0, last + TimeDelta::microseconds(nth))));
            server.write(flood);
            let mut polls = Polls::of(server);
            let counted = |polls: &Polls, batch: &XelEventBatch| {
                let whole = polls.whole(batch);
                seen(batch).iter().filter(|(at, _)| whole.contains(at)).count()
            };
            for _ in 0..3 {
                polls.read().await;
                polls.server.wait(TimeDelta::minutes(5));
            }
            let (asked, _) = polls.server.so_far();
            let batch = polls.read().await;
            assert_eq!(seen(&batch), polls.newest(), "{at_once} {}", polls.trail());
            assert_eq!(counted(&polls, &batch), complete, "{at_once}: {:?} {}", batch.unread, polls.trail());
            let asked = polls.server.so_far().0 - asked;
            assert_eq!(asked, FAILURES.len(), "it only looks for new ones: {at_once} {}", polls.trail());

            let now = polls.server.now;
            polls.server.write(vec![event(0, now)]);
            polls.server.wait(TimeDelta::seconds(1));
            let batch = polls.read().await;
            assert_eq!(seen(&batch).last(), Some(&(shown(now), 0)), "{at_once} {}", polls.trail());
            assert_eq!(counted(&polls, &batch), with_the_next, "{at_once}: {:?} {}", batch.unread, polls.trail());
        }
    }
}

/// A server can find nothing for a value that it doesn't understand, or everything. The first looks like a server where
/// nothing fails, and the second takes as long as the whole file. So the first read that depends on it asks for one failure
/// that it knows.
#[tokio::test]
async fn a_read_notices_how_the_server_compares_a_time() {
    for (finds, compares) in [(Finds::ByBits, Compares::Bits), (Finds::ByTime, Compares::Right)] {
        let mut polls = Polls::of(FileServer::new(NOON));
        polls.server.finds = finds;
        flooded(&mut polls.server);
        assert!(polls.reads_until_the_newest().await <= 2);
        assert_eq!(polls.kept.learned.compares, compares);
        polls.reads_until_whole().await;
    }
    for finds in [Finds::Nothing, Finds::Everything] {
        let mut polls = Polls::of(FileServer::new(NOON));
        polls.server.finds = finds;
        // No two blocks in a row are of the same size, so their place doesn't lead to the newest ones either.
        let mut failures = failures_since(0, polls.server.now, polls.server.now + TimeDelta::minutes(4), 400);
        polls.server.wait(TimeDelta::minutes(4));
        for in_a_block in [4, 9, 14, 19].into_iter().cycle() {
            if failures.is_empty() {
                break;
            }
            let rest = failures.split_off(in_a_block.min(failures.len()));
            polls.server.write(std::mem::replace(&mut failures, rest));
        }
        let first = polls.read().await;
        assert_eq!(polls.kept.learned.compares, Compares::Wrong, "{finds:?}");
        assert!(matches!(first.unread, Some(UnreadLog::Newest { not_by_time: true, .. })), "{:?}", first.unread);
        // It goes on block by block, and says that newer ones are unread until it has them.
        let reads = polls.reads_until_the_newest().await;
        assert!((2..=20).contains(&reads), "{finds:?}: {reads}");
        let times: Vec<_> = polls.server.asked.iter().filter(|asked| asked.in_window).collect();
        assert!(times.len() <= 4 && times.iter().all(|asked| asked.returned <= 1), "{finds:?}: {times:?}");
    }
}

/// One failure can't show everything that a server does with a time. When a read gets something else than it asked for, it
/// says so once, and then no read depends on a time again.
#[tokio::test]
async fn a_server_that_passes_the_test_and_then_gives_something_else_fails_one_read() {
    let mut polls = Polls::of(FileServer::new(NOON));
    polls.server.finds = Finds::ByItsBeginning;
    let mut failed = 0;
    for _ in 0..12 {
        fail(&mut polls.server, &[0], TimeDelta::minutes(5), 400, 10);
        match polls.try_read().await {
            Ok(batch) => polls.check(&batch),
            Err(_) => failed += 1,
        }
        polls.server.wait(TimeDelta::minutes(5));
    }
    assert_eq!((failed, polls.kept.learned.compares), (1, Compares::Wrong));
}

/// Without their names no block says in which file it is. So each read begins again, and it can still use the time.
#[tokio::test]
async fn a_server_that_does_not_list_its_files_still_gives_its_newest_failures() {
    let mut polls = Polls::of(FileServer::new(NOON));
    polls.server.lists_its_files = false;
    flooded(&mut polls.server);
    for _ in 0..3 {
        assert!(polls.reads_until_the_newest().await <= 2);
        polls.server.wait(TimeDelta::minutes(5));
        fail(&mut polls.server, &[0], TimeDelta::minutes(5), 50, 10);
    }
}

/// Culprit doesn't ask a Managed Instance for its files, and nobody has measured the reads there. `read` holds the limits for
/// questions and bytes, and the time has to be the same, too.
#[tokio::test]
async fn a_server_that_lists_no_files_is_not_read_for_longer() {
    for since in [NOON, "2026-10-12T02:00:00Z"] {
        for (history, write) in HISTORIES {
            let mut polls = Polls::of(FileServer::new(since));
            polls.server.lists_its_files = false;
            write(&mut polls.server);
            for _ in 0..6 {
                polls.read().await;
                polls.server.wait(TimeDelta::minutes(5));
            }
            assert!(polls.longest <= Duration::from_secs(1), "{since} {history}: {:?}", polls.longest);
        }
    }
}

/// The places can be wrong: somebody can delete a file and make another one of the same name.
#[tokio::test]
async fn a_read_that_ran_out_of_time_keeps_its_place_and_one_that_was_refused_begins_again() {
    let refusals: [(fn() -> crate::session::ReadError, bool); 2] = [
        (|| crate::session::ReadError::Stopped(CollectionStop::TimedOut), true),
        (|| culprit_model::Error::new(culprit_model::ErrorCode::QueryFailed, "The offset is invalid").into(), false),
    ];
    for (refusal, keeps) in refusals {
        let mut polls = Polls::of(FileServer::new(NOON));
        fail(&mut polls.server, &[0], TimeDelta::hours(1), 10, 2);
        polls.read().await;
        polls.server.refusal = Some(refusal);
        assert!(polls.try_read().await.is_err());
        polls.server.refusal = None;
        let asked = polls.server.asked.len();
        polls.read().await;
        assert_eq!(polls.server.asked[asked].after.is_some(), keeps);
    }
}

/// SQL Server begins a file when the last one is full, and when somebody starts its session again.
#[tokio::test]
async fn a_new_file_between_two_reads_costs_no_failure() {
    let mut polls = Polls::of(FileServer::new(NOON));
    fail(&mut polls.server, &[0, 1, 2], TimeDelta::minutes(5), 12, 4);
    polls.read().await;
    polls.server.wait(TimeDelta::minutes(5));
    fail(&mut polls.server, &[0, 1, 2], TimeDelta::minutes(3), 6, 2);
    let old = polls.server.asked.last().unwrap().path.clone();
    let new = polls.server.begin_file();
    fail(&mut polls.server, &[0, 1, 2], TimeDelta::minutes(1), 6, 2);
    let asked = polls.server.asked.len();
    let batch = polls.read().await;
    assert_eq!((batch.observations.len(), batch.unread), (24, None));
    let asked = &polls.server.asked[asked..];
    assert!(asked.iter().all(|asked| if asked.path == old { asked.after.is_some() } else { asked.path == new }));
}

/// The next file begins in the very millisecond of many failures, and SQL Server removes the one with them before a read had
/// time for all. "Everything since then is there" must not include this millisecond.
#[tokio::test]
async fn a_failure_of_the_millisecond_in_which_the_next_file_begins_is_not_lost_without_a_word() {
    let mut polls = Polls::of(FileServer::new(NOON));
    let now = polls.server.now;
    for _ in 0..3 {
        polls.server.write(vec![event(0, now); 40]);
    }
    polls.server.begin_file();
    polls.server.wait(TimeDelta::seconds(1));
    assert!(seen(&polls.read().await).len() < 120);
    polls.server.wait(TimeDelta::minutes(5));
    polls.server.remove_the_oldest_file();
    let Some(UnreadLog::Before { time }) = polls.read().await.unread else { panic!("{}", polls.trail()) };
    assert_eq!(at(&time), shown(now) + walk::SHOWN);
}

/// The sizes in the list are from before that, also on Windows, where the read looks into the file first.
#[tokio::test]
async fn a_failure_that_happens_while_the_server_lists_its_files_is_listed_once() {
    let cases = [Kind::Linux, Kind::Windows].into_iter().flat_map(|kind| [(kind, false), (kind, true)]);
    for ((kind, begins_a_file), others) in cases.flat_map(|case| [(case, 0), (case, 90)]) {
        let mut polls = Polls::of(FileServer::new(NOON));
        polls.server.is_on(kind);
        fail(&mut polls.server, &[0], TimeDelta::minutes(1), 1, 1);
        polls.read().await;
        polls.server.wait(TimeDelta::minutes(5));
        fail(&mut polls.server, &[0], TimeDelta::minutes(1), others, 10);
        polls.server.wait(TimeDelta::seconds(1));
        let late = event(1, polls.server.now - TimeDelta::seconds(100));
        polls.server.while_it_lists = Some(Meanwhile { begins_a_file, events: vec![late] });
        polls.read().await;
        polls.server.wait(TimeDelta::minutes(5));
        polls.reads_until_whole().await;
        assert_eq!(seen(&polls.read().await).len(), others as usize + 2, "{kind:?}, {begins_a_file}, {others}");
    }
}

/// A server that doesn't list its files doesn't say either that it removed one. The answer once claimed to have everything.
#[tokio::test]
async fn a_server_that_lists_no_files_says_that_unread_failures_of_a_removed_file_are_missing() {
    for is_read in [false, true] {
        let mut polls = Polls::of(FileServer::new(NOON));
        polls.server.lists_its_files = false;
        fail(&mut polls.server, &[0], TimeDelta::minutes(4), 100, 10);
        polls.server.wait(TimeDelta::seconds(1));
        assert!(seen(&polls.read().await).len() < 100);
        if is_read {
            polls.reads_until_whole().await;
        }
        polls.server.wait(TimeDelta::minutes(5));
        polls.server.begin_file();
        fail(&mut polls.server, &[0], TimeDelta::zero(), 1, 1);
        polls.server.wait(TimeDelta::seconds(1));
        if is_read {
            // The first event of a file can have waited for three minutes. Only then nobody can have missed the end of the other.
            polls.server.wait(TimeDelta::minutes(4));
            polls.read().await;
            polls.server.wait(TimeDelta::minutes(5));
        }
        polls.server.remove_the_oldest_file();
        let unread = polls.read().await.unread;
        assert_eq!(unread.is_some(), !is_read, "{unread:?}");
    }
}

/// With one failure in each millisecond, every time that a read asks for is also the time of a failure.
#[tokio::test]
async fn a_failure_exactly_at_the_border_of_a_time_comes_once() {
    for finds in [Finds::ByBits, Finds::ByTime] {
        for times in [1, 3] {
            let mut polls = Polls::of(FileServer::new(NOON));
            polls.server.finds = finds;
            for _ in 0..4 {
                let (since, now) = (polls.server.now - TimeDelta::seconds(20), polls.server.now);
                let all: Vec<_> =
                    (1..=20_000).flat_map(|nth| vec![event(0, since + TimeDelta::milliseconds(nth)); times]).collect();
                assert_eq!(all.last().unwrap().at, now);
                for block in all.chunks(100) {
                    polls.server.write(block.to_vec());
                }
                assert!(polls.reads_until_the_newest().await <= 2);
                polls.server.wait(TimeDelta::minutes(5));
            }
            polls.reads_until_whole().await;
        }
    }
}

/// SQL Server can write a failure two minutes after it happened, behind newer ones. The read that got those has already
/// gone on to older ones then.
#[tokio::test]
async fn a_failure_that_is_written_late_is_found_among_those_that_were_read() {
    for older in [0, 60, 600] {
        let mut polls = Polls::of(FileServer::new(NOON));
        fail(&mut polls.server, &[0], TimeDelta::minutes(30), older, 10);
        polls.read().await;
        let late = polls.server.now - TimeDelta::seconds(115);
        polls.server.write(vec![event(1, late)]);
        polls.server.wait(TimeDelta::seconds(1));
        let batch = polls.read().await;
        assert!(seen(&batch).contains(&(shown(late), 1)), "{older}: {}", polls.trail());
        polls.reads_until_whole().await;
    }
}

/// The new failures then have older times than those that were read.
#[tokio::test]
async fn a_clock_that_somebody_sets_back_hides_no_new_failure() {
    for older in [6, 600] {
        let mut polls = Polls::of(FileServer::new(NOON));
        fail(&mut polls.server, &[0], TimeDelta::minutes(10), older, 10);
        polls.reads_until_whole().await;
        polls.server.wait(TimeDelta::seconds(-100));
        let now = polls.server.now;
        polls.server.write(vec![event(1, now)]);
        polls.server.wait(TimeDelta::seconds(1));
        let batch = polls.read().await;
        assert!(seen(&batch).contains(&(shown(now), 1)), "{older}: {}", polls.trail());
    }
}

/// Numbers in a fixed order that look like chance, so a history that fails is the same one the next time.
struct Chance(u64);

impl Chance {
    fn below(&mut self, limit: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % limit
    }

    fn one_of<T: Copy>(&mut self, all: &[T]) -> T {
        all[self.below(all.len() as u64) as usize]
    }
}

/// Files that end and vanish, floods, hundreds of failures at once, quiet hours, failures that SQL Server writes late, a
/// clock that somebody sets back, and a server that is sometimes slow. `read` checks that no answer lists a failure twice
/// or claims to have one that it lacks.
async fn anything_happens(chance: &mut Chance, since: &str, kind: Kind) -> Polls {
    let mut polls = Polls::of(FileServer::new(since));
    polls.server.is_on(kind);
    polls.server.finds = chance.one_of(&[Finds::ByBits, Finds::ByBits, Finds::ByTime]);
    polls.room.events = chance.one_of(&[128, 128, 20, 3]);
    polls.server.begin_file();
    for _ in 0..chance.below(12) + 3 {
        // An event can be two minutes late, and three are left for that. So there is only one minute for the clock.
        let (mut is_set_back, mut meanwhile) = (false, None);
        for _ in 0..chance.below(4) {
            let names = chance.one_of(&[&[0][..], &[1], &[2], &[0, 1], &[0, 1, 2]]);
            let during = TimeDelta::seconds(chance.one_of(&[0, 1, 60, 300, 7_200]));
            let times = chance.one_of(&[1, 3, 30, 60, 500, 5_000]);
            let in_a_block = chance.one_of(&[1, 10, 50, 300]);
            let since = (polls.server.now - during).max(polls.earliest).min(polls.server.now);
            // More of them at one moment and in one block than this server can return in a second never come.
            let is_short = polls.server.now - since < TimeDelta::seconds(2);
            let times = if is_short { times.min(30) } else { times };
            fail_since(&mut polls.server, names, since, times, if times > 500 { 300 } else { in_a_block });
            polls.earliest = polls.earliest.max(polls.server.now - TimeDelta::minutes(2));
            match chance.below(10) {
                0 => drop(polls.server.begin_file()),
                1 => polls.server.remove_the_oldest_file(),
                2 => {
                    let late = polls.server.now - TimeDelta::seconds(chance.below(120) as i64);
                    polls.server.write(vec![event(0, late.max(polls.earliest))]);
                }
                3 => polls.server.wait(TimeDelta::seconds(chance.one_of(&[1, 3_600, 90_000]))),
                4 if !is_set_back => {
                    is_set_back = true;
                    let back = TimeDelta::seconds(chance.one_of(&[1, 20, 50]));
                    polls.server.wait(-back);
                    polls.earliest -= back;
                }
                5 => {
                    let (times, spread) = chance.one_of(&[(50, 5), (200, 20), (200, 50), (400, 500), (400, 5_000)]);
                    let since = polls.server.now - TimeDelta::milliseconds(spread);
                    if since >= polls.earliest {
                        fail_since(&mut polls.server, names, since, times, 1_000);
                    }
                }
                6 => meanwhile = Some((names[0], chance.below(2) == 1)),
                _ => {}
            }
        }
        polls.server.returning = Duration::from_micros(chance.one_of(&[100, 1_000, 12_000, 12_000, 25_000]));
        polls.server.opening = Duration::from_millis(chance.one_of(&[4, 60, 60, 120, 400]));
        let now = polls.server.now;
        let of = |(name, begins_a_file)| Meanwhile { begins_a_file, events: vec![event(name, now)] };
        polls.server.while_it_lists = meanwhile.map(of);
        polls.read().await;
        polls.server.wait(TimeDelta::seconds(chance.one_of(&[60, 300, 300])));
    }
    (polls.server.returning, polls.server.opening) = (Duration::from_millis(12), Duration::from_millis(60));
    polls
}

#[test]
fn whatever_happens_between_the_reads_no_failure_is_listed_twice_or_silently_missing() {
    none_goes_wrong(300, 50, &[(Kind::Linux, 996), (Kind::Linux, 1355), (Kind::Linux, 1698)], async |history, kind| {
        let mut polls = anything_happens(&mut Chance(history), NOON, kind).await;
        let floods = polls.floods();
        if kind == Kind::WithoutAList {
            // Without the places in its files, a read can begin with the same failures again and again. It has to say so.
            polls.reads_for_hours().await;
            return;
        }
        let newest = polls.reads_until_the_newest().await;
        let whole = polls.reads_until_whole().await;
        // Other floods can still be unread here when the last ones come. And for a list of three, a step gets only four failures.
        let more = if floods > 1 { 3 } else { 0 } + if polls.room.events == 3 { 2 } else { 0 };
        let is_quick = newest <= reads_for(floods) + more && whole <= 40;
        let trail = polls.trail();
        assert!(
            is_quick,
            "{floods} floods: {newest} reads until the newest failure, {whole} more until all of them {trail}"
        );
    });
}

/// From 21:40 to 04:13 no value has the bits of an event's time. A read can lack failures of these hours for longer, or for
/// good, but it always says so.
#[test]
fn in_the_hours_without_a_value_every_answer_says_what_is_missing() {
    let before = [(Kind::Linux, 408), (Kind::Linux, 536), (Kind::Linux, 1326), (Kind::Windows, 408)];
    none_goes_wrong(300, 50, &before, async |history, kind| {
        let mut chance = Chance(history);
        let since = chance.one_of(&["2026-10-11T21:20:00Z", "2026-10-12T01:00:00Z", "2026-10-12T03:50:00Z"]);
        anything_happens(&mut chance, since, kind).await.reads_for_hours().await;
    });
}

/// The first block of every file begins at the same place. That nothing was behind it in the file that ended says nothing
/// about the next one.
#[tokio::test]
async fn a_look_behind_the_block_of_an_older_file_says_nothing_about_the_next_file() {
    let mut polls = Polls::of(FileServer::new("2026-10-12T02:00:00Z"));
    (polls.server.opening, polls.server.returning) = (Duration::from_millis(5), Duration::from_micros(200));
    fail(&mut polls.server, &[0], TimeDelta::seconds(5), 10, 10);
    polls.read().await;
    polls.server.wait(TimeDelta::minutes(4));
    polls.server.begin_file();
    polls.server.wait(TimeDelta::minutes(1));
    fail(&mut polls.server, &[0], TimeDelta::milliseconds(65), 3_000, 3_000);
    polls.server.wait(TimeDelta::seconds(10));
    let now = polls.server.now;
    polls.server.write(vec![event(0, now)]);
    polls.server.wait(TimeDelta::seconds(10));
    assert!(seen(&polls.read().await).contains(&(shown(now), 0)), "{}", polls.trail());
}

/// A look behind a block takes one of the few questions that such a server has time for. If each read began with it, none
/// would get further in the block.
#[tokio::test]
async fn a_slow_server_gives_a_block_to_its_end_although_each_read_looks_behind_it() {
    let mut polls = Polls::of(FileServer::new("2026-10-12T02:00:00Z"));
    (polls.server.opening, polls.server.returning) = (Duration::from_millis(200), Duration::from_micros(500));
    fail(&mut polls.server, &[0], TimeDelta::milliseconds(65), 800, 800);
    polls.server.wait(TimeDelta::minutes(5));
    let reads = polls.reads_until_whole().await;
    println!("whole after {reads} reads");
    assert!(reads <= 12, "{reads} {}", polls.trail());
}

/// In these hours a read can only skip failures by their place. A flood fills its blocks, so nearly all of them have the
/// same distance. Each fourth place of a block is one of 4,096 bytes here, so 300 failures take 307,200 of them.
#[tokio::test]
async fn a_flood_in_the_hours_without_a_value_shows_its_last_block_after_two_reads() {
    type Flood<'a> = (&'a str, i32, &'a dyn Fn(usize) -> usize);
    let full = |in_a_block: usize| move |_: usize| in_a_block;
    // Somebody who asks what the session has makes it write a block that isn't full, and SQL Server 2017 sometimes writes
    // one that is a little longer.
    let broken = |nth: usize| match nth % 10 {
        4 => 120,
        5 => 304,
        _ => 300,
    };
    let broken_once = |nth: usize| if (60..70).contains(&nth) { broken(nth) } else { 300 };
    let floods: [Flood<'_>; 7] = [
        ("small", 400, &full(10)),
        ("medium", 2_000, &full(40)),
        ("large", 4_000, &full(70)),
        ("full", 40_000, &full(300)),
        ("broken once", 40_000, &broken_once),
        ("broken", 40_000, &broken),
        ("broken, 73 blocks", 21_000, &broken),
    ];
    for since in ["2026-10-11T22:00:00Z", "2026-10-12T02:00:00Z"] {
        for (flood, times, in_a_block) in floods {
            for has_a_history in [false, true] {
                let mut polls = Polls::of(FileServer::new(since));
                if has_a_history {
                    quiet(&mut polls.server);
                    polls.reads_until_whole().await;
                }
                let mut events = failures_since(0, polls.server.now, polls.server.now + TimeDelta::minutes(4), times);
                polls.server.wait(TimeDelta::minutes(4));
                let mut last_block = Vec::new();
                for nth in 0.. {
                    if events.is_empty() {
                        break;
                    }
                    let rest = events.split_off(in_a_block(nth).min(events.len()));
                    last_block = std::mem::replace(&mut events, rest);
                    polls.server.write(last_block.clone());
                }
                print!("{since} {flood} {has_a_history}: seconds behind the newest failure:");
                let newest = polls.newest().pop().unwrap().0;
                for read in 1..=6 {
                    let batch = polls.read().await;
                    let last = seen(&batch).last().map(|(at, _)| *at);
                    print!(" {:?}", last.map(|last| (newest - last).as_seconds_f64()));
                    if read == 2 {
                        let is_there = last.is_some_and(|last| last >= shown(last_block[0].at));
                        assert!(is_there || flood.starts_with("broken"), "{since} {flood}: {last:?} {}", polls.trail());
                    }
                    assert!(last == Some(newest) || batch.unread.is_some(), "{since} {flood}: it says what is missing");
                    polls.server.wait(TimeDelta::minutes(5));
                }
                println!();
                assert!(polls.longest <= Duration::from_secs(1), "{since} {flood}: {:?}", polls.longest);
            }
        }
    }
}

/// SQL Server 2017 to 2022 on the machines of GitHub wrote 6,000 failures into one block within 65 ms. An answer has room for
/// 129 of them, whatever time it has. The reads once took that for a lack of time and waited for the next one, which waited,
/// too. On a slower server the other two names came first in each read, so this one never had more time than before.
#[tokio::test]
async fn a_block_with_a_thousand_failures_hides_no_newer_one_in_the_hours_without_a_value() {
    let mut has_unread_ones = 0;
    for (opening, returning) in
        [(5, 60), (5, 1_000), (20, 1_000), (60, 1_000), (60, 12_000), (100, 2_000), (100, 20_000), (200, 1_000)]
    {
        for reads_before in 0..=6 {
            let mut polls = Polls::of(FileServer::new("2026-10-12T02:00:00Z"));
            (polls.server.opening, polls.server.returning) =
                (Duration::from_millis(opening), Duration::from_micros(returning));
            fail(&mut polls.server, &[0], TimeDelta::milliseconds(65), 1_000, 1_000);
            for _ in 0..reads_before {
                polls.server.wait(TimeDelta::minutes(5));
                polls.read().await;
            }
            let now = polls.server.now;
            polls.server.write(vec![event(0, now)]);
            polls.server.wait(TimeDelta::minutes(2));
            let mut reads = 1;
            let answer = loop {
                let answer = polls.read().await;
                if seen(&answer).contains(&(shown(now), 0)) {
                    break answer;
                }
                polls.server.wait(TimeDelta::minutes(5));
                reads += 1;
                assert!(reads < 40, "{opening} + {returning} after {reads_before}: it never comes {}", polls.trail());
            };
            // The answer still says from when on nothing is missing, and that is behind each failure that it lacks.
            let listed = seen(&answer);
            let missing = polls.there.iter().rfind(|failure| !listed.contains(failure)).unwrap().0;
            let whole = polls.whole(&answer);
            let is_told = answer.unread.is_some() && (whole.start > missing || whole.end <= missing);
            assert!(is_told, "{opening} + {returning}: {missing} and {whole:?}");
            has_unread_ones += usize::from(polls.server.given.len() < 1_000);
            // A server that needs 200 ms to open a file has time for three questions, and there are three names.
            let most = if opening == 200 { 3 } else { 2 };
            assert!(reads <= most, "{opening} + {returning} after {reads_before}: {reads} reads {}", polls.trail());
        }
    }
    assert!(has_unread_ones > 20, "in {has_unread_ones} of 56 cases nobody had read all of the block before");
}

/// Two kinds of failures flood the same block, and each has more than one read has time or room for. The one that had to wait
/// comes first in the next read, so both go on in every two reads. The function returns what it has skipped once more, so what
/// one statement can return in its time ends that, and the answer says that the rest is missing.
#[tokio::test]
async fn two_floods_at_once_both_go_on_in_every_two_reads_in_the_hours_without_a_value() {
    const OF_EACH: usize = 3_000;
    for (opening, returning) in
        [(5, 60), (5, 1_000), (20, 1_000), (60, 1_000), (60, 12_000), (100, 2_000), (200, 1_000), (450, 1_000)]
    {
        let mut polls = Polls::of(FileServer::new("2026-10-12T02:00:00Z"));
        (polls.server.opening, polls.server.returning) =
            (Duration::from_millis(opening), Duration::from_micros(returning));
        fail(&mut polls.server, &[0, 1], TimeDelta::milliseconds(130), 2 * OF_EACH as i32, 2 * OF_EACH);
        let in_a_step = ((900 - opening) * 1_000 / returning) as usize;
        // A server that needs 200 ms to open a file has time for three questions, and there are three names. With 450 ms it's one
        // question, and every second one looks behind the block.
        let reads = match opening {
            450 => 6,
            200 => 4,
            _ => 2,
        };
        let enough = (in_a_step * 4 / 5).min(OF_EACH);
        let mut given = vec![[0, 0]];
        while given.last().unwrap().iter().any(|given| *given < enough) {
            polls.server.wait(TimeDelta::minutes(5));
            let answer = polls.read().await;
            assert!(answer.unread.is_some(), "{opening} + {returning}: nobody says that there are more");
            let of = |kind: usize| polls.server.given.iter().filter(|(name, ..)| *name == FAILURES[kind]).count();
            given.push([of(0), of(1)]);
            let (last, before) = (given[given.len() - 1], given[given.len().saturating_sub(1 + reads)]);
            for kind in [0, 1] {
                let goes_on = last[kind] > before[kind] || last[kind] >= enough || given.len() <= reads;
                assert!(goes_on, "{opening} + {returning}: {given:?} {}", polls.trail());
            }
        }
        println!("{opening} + {returning}: {given:?}");
    }
}

/// The same on a server that is slow for some reads and then fast again. As long as it's slow, nobody gets further than its
/// second allows. From the first fast read on, both go on again in every two reads, until they have everything.
#[tokio::test]
async fn two_floods_at_once_both_go_on_again_when_the_server_is_fast_again() {
    const OF_EACH: usize = 3_000;
    for slow_reads in [1, 2, 3, 8, 9] {
        let mut polls = Polls::of(FileServer::new("2026-10-12T02:00:00Z"));
        fail(&mut polls.server, &[0, 1], TimeDelta::milliseconds(130), 2 * OF_EACH as i32, 2 * OF_EACH);
        let mut given = Vec::new();
        for read in 0..40 {
            let (opening, returning) = if read < slow_reads { (20, 3_000) } else { (5, 60) };
            (polls.server.opening, polls.server.returning) =
                (Duration::from_millis(opening), Duration::from_micros(returning));
            polls.server.wait(TimeDelta::minutes(5));
            polls.read().await;
            let of = |kind: usize| polls.server.given.iter().filter(|(name, ..)| *name == FAILURES[kind]).count();
            given.push([of(0), of(1)]);
            if read > slow_reads {
                let (last, before) = (given[read], given[read - 2]);
                let goes_on = [0, 1].map(|kind| last[kind] > before[kind] || last[kind] == OF_EACH);
                assert_eq!(goes_on, [true; 2], "{slow_reads}: {given:?} {}", polls.trail());
            }
        }
        assert_eq!(given.last(), Some(&[OF_EACH; 2]), "{slow_reads}: {given:?}");
        println!("{slow_reads}: {given:?}");
    }
}

/// Measured on SQL Server 2019 and 2022: beside other work each of 400 failures took 3 ms, so nobody could get the last ones of
/// their block in one second. Minutes later they took 0.06 ms. The reads went on with the time that they knew, and never
/// found out.
#[tokio::test]
async fn a_server_that_is_fast_again_shows_the_end_of_a_block_in_the_hours_without_a_value() {
    for slow_reads in 1..=6 {
        let mut polls = Polls::of(FileServer::new("2026-10-12T02:00:00Z"));
        (polls.server.opening, polls.server.returning) = (Duration::from_millis(20), Duration::from_micros(3_000));
        fail(&mut polls.server, &[0], TimeDelta::milliseconds(65), 400, 400);
        let newest = polls.newest().pop().unwrap();
        for _ in 0..slow_reads {
            polls.server.wait(TimeDelta::minutes(5));
            let answer = polls.read().await;
            assert!(seen(&answer).contains(&newest) || answer.unread.is_some());
        }
        (polls.server.opening, polls.server.returning) = (Duration::from_millis(5), Duration::from_micros(60));
        polls.server.wait(TimeDelta::minutes(5));
        let reads = polls.reads_until_the_newest().await;
        assert!(reads <= 2 && seen(&polls.read().await).contains(&newest), "{slow_reads}: {reads} {}", polls.trail());
    }
}

/// Without a newer block nothing says where the end of such a block is, so the reads go through it.
#[tokio::test]
async fn a_block_with_thousands_of_failures_is_read_to_its_end_in_the_hours_without_a_value() {
    for (times, most) in [(1_000, 2), (3_000, 5), (6_000, 15)] {
        let mut polls = Polls::of(FileServer::new("2026-10-12T02:00:00Z"));
        // As fast as the servers on the machines of GitHub.
        (polls.server.opening, polls.server.returning) = (Duration::from_millis(5), Duration::from_micros(60));
        fail(&mut polls.server, &[0], TimeDelta::milliseconds(65), times, 6_000);
        polls.server.wait(TimeDelta::minutes(5));
        let newest = polls.newest().pop().unwrap();
        let mut reads = 1;
        while !seen(&polls.read().await).contains(&newest) {
            polls.server.wait(TimeDelta::minutes(5));
            reads += 1;
            assert!(reads <= most, "{times}: it doesn't come {}", polls.trail());
        }
        println!("{times}: {reads} reads");
        assert!(polls.longest <= Duration::from_secs(1), "{:?}", polls.longest);
    }
}

/// The failures of the last minute then have times that are still to come. An answer once said that nothing was missing from
/// the first one in its list on, although it had left out later ones.
#[tokio::test]
async fn an_answer_knows_what_it_left_out_after_somebody_set_the_clock_back() {
    let mut polls = Polls::of(FileServer::new("2026-10-12T03:50:00Z"));
    polls.read().await;
    let since = polls.server.now;
    polls.server.wait(TimeDelta::seconds(45));
    // In each block there are 40 errors and 3 statements that ran out of time.
    let errors = failures_since(0, since, polls.server.now, 2_000);
    let others = failures_since(1, since, polls.server.now, 150);
    for (errors, others) in errors.chunks(40).zip(others.chunks(3)) {
        polls.server.write([errors, others].concat());
    }
    polls.server.now = since;
    (polls.server.opening, polls.server.returning) = (Duration::from_millis(4), Duration::from_micros(100));
    let listed = seen(&polls.read().await);
    assert!(listed.len() == polls.room.events && listed[0].0 > since, "{:?}", listed[0]);
    for _ in 0..3 {
        polls.server.wait(TimeDelta::minutes(1));
        polls.read().await;
    }
}

/// The value for a time in these hours is the last one before them, or the first one behind them. That one is in the
/// future, so a part of the file that begins there and a part that ends there would both get what fails from now on.
#[tokio::test]
async fn a_failure_in_the_hours_without_a_value_is_never_listed_twice() {
    for finds in [Finds::ByBits, Finds::ByTime] {
        let mut polls = Polls::of(FileServer::new("2026-10-12T03:30:00Z"));
        polls.server.finds = finds;
        for poll in 0..12 {
            // More than a read has time for, and then a few.
            let times = if poll % 4 == 0 { 400 } else { 5 };
            fail(&mut polls.server, &[2], TimeDelta::minutes(1), times, 10);
            polls.read().await;
            polls.server.wait(TimeDelta::minutes(5));
        }
    }
}

/// Each read has time for one or two steps, and there is always something new. The older ones still get their turn.
#[tokio::test]
async fn a_very_slow_server_with_new_failures_all_the_time_still_gives_its_older_ones() {
    let mut polls = Polls::of(FileServer::new(NOON));
    (polls.server.opening, polls.server.returning) = (Duration::from_millis(200), Duration::from_millis(40));
    fail(&mut polls.server, &[0, 1, 2], TimeDelta::hours(2), 30, 5);
    let before = polls.happened();
    for reads in 1..=60 {
        for name in 0..FAILURES.len() {
            let now = polls.server.now;
            polls.server.write(vec![event(name, now)]);
        }
        let listed = seen(&polls.read().await);
        if before.iter().all(|event| listed.contains(event)) {
            println!("the older ones are there after {reads} reads");
            return;
        }
        polls.server.wait(TimeDelta::minutes(5));
    }
    panic!("the older failures never come");
}
