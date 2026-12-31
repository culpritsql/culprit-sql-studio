//! What a collector gets that asks a server for its deadlocks every five minutes. The server returns one event in 12 ms.
use super::super::system_health;
use super::*;
use crate::event_files::histories::{brief, none_goes_wrong};
use crate::event_files::played::{FileServer, Happened, Kind, Meanwhile, PATTERN, at, shown};
use crate::event_files::{Log, WRITTEN_AFTER, fixture};
use crate::plan_capture::fixture::{event_of, whole_graph};
use chrono::{SecondsFormat, TimeDelta};
use culprit_protocol::CollectionBudget;
use serde_json::json;
use std::{cmp::Reverse, collections::BTreeSet, time::Duration};

const NOON: &str = "2026-10-11T12:00:00Z";
/// In these hours, SQL Server 2017 to 2022 can't compare the time of an event with any value.
const WITHOUT_A_VALUE: &str = "2026-10-12T02:00:00Z";
/// What a collector keeps between two reads.
const MOST_KEPT_BYTES: usize = 64 * 1024;

/// A collector and its server.
struct Polls {
    server: FileServer,
    epoch: &'static str,
    room: Room,
    log: Log,
    position: Option<String>,
    /// Everything before this was read, or is a gap that somebody was told about.
    last_until: Option<DateTime<Utc>>,
    /// When the deadlocks happened that the answers had, and their IDs.
    told: Vec<(DateTime<Utc>, String)>,
    began: Option<DateTime<Utc>>,
    /// The last gap that an answer named.
    gap: Option<DateTime<Utc>>,
    /// How many deadlocks there were. It makes each of them another one.
    written: i64,
    /// What each poll asked and where it ended.
    trail: Vec<String>,
}

impl Polls {
    fn new() -> Self {
        Self::on(FileServer::new(NOON))
    }

    fn on(mut server: FileServer) -> Self {
        let room = system_health::room(&system_health::budget(&CollectionBudget::ordinary_read()));
        server.answer_limit = room.limits().answer_bytes();
        Self {
            server,
            epoch: "first start",
            room,
            log: Log::usual(PATTERN),
            position: None,
            last_until: None,
            told: Vec::new(),
            began: None,
            gap: None,
            written: 0,
            trail: Vec::new(),
        }
    }

    /// Less than a collector allows, so that a few deadlocks already fill one answer. The driver of the server has the same
    /// limit, because it drops a larger answer as a whole.
    fn take_answers_of(&mut self, bytes: u32) {
        self.room.answer_bytes = bytes;
        self.server.answer_limit = self.room.limits().answer_bytes();
    }

    /// A deadlock with this value in its statements. The clocks of its sessions tell it from all others.
    fn deadlock(&mut self, at: DateTime<Utc>, value: &str) -> Happened {
        self.written += 1;
        let clock = self::at("2026-01-01T00:00:00Z") + TimeDelta::milliseconds(self.written);
        let clock = clock.format("%Y-%m-%dT%H:%M:%S%.3f").to_string();
        Happened {
            name: DEADLOCK,
            at,
            xml: event_of(&utc(at), &whole_graph(value).replace("2026-10-11T12:04:58.070", &clock)),
        }
    }

    /// Each of these blocks has one deadlock. They happened so many seconds ago.
    fn write(&mut self, seconds_ago: &[i64]) {
        for seconds in seconds_ago {
            let deadlock = self.deadlock(self.server.now - TimeDelta::seconds(*seconds), "x");
            self.server.write(vec![deadlock]);
        }
    }

    /// One block with a deadlock for each of these: how many seconds ago it happened, and about how many characters it has.
    fn write_sized(&mut self, deadlocks: &[(i64, usize)]) {
        let now = self.server.now;
        let small = self.deadlock(now, "").xml.len();
        // The graph has the value six times.
        let of = |characters: usize| "x".repeat(characters.saturating_sub(small) / 6);
        let sized = |(ago, characters): &(i64, usize)| self.deadlock(now - TimeDelta::seconds(*ago), &of(*characters));
        let block = deadlocks.iter().map(sized).collect();
        self.server.write(block);
    }

    /// How many seconds before noon each deadlock happened that somebody was told about.
    fn told_ago(&self) -> Vec<i64> {
        let mut told: Vec<_> = self.told.iter().map(|(time, _)| (at(NOON) - *time).num_seconds()).collect();
        told.sort_unstable_by_key(|ago| Reverse(*ago));
        told
    }

    /// So many in the time that ends now.
    fn storm(&mut self, during: TimeDelta, times: i32, in_a_block: usize) {
        let now = self.server.now;
        let deadlocks: Vec<_> =
            (1..=times).map(|nth| self.deadlock(now - during * (times - nth) / times, "x")).collect();
        for block in deadlocks.chunks(in_a_block) {
            self.server.write(block.to_vec());
        }
    }

    /// The same, a second apart, with large reports. The last one happens now.
    fn storm_of_large(&mut self, times: i64) {
        let deadlocks: Vec<_> = (0..times).rev().map(|ago| (ago, 135_000)).collect();
        for block in deadlocks.chunks(5) {
            self.write_sized(block);
        }
    }

    async fn read(&mut self, window: (DateTime<Utc>, DateTime<Utc>)) -> Result<Covered> {
        let after = self.position.clone();
        let request = Request { log: &self.log, epoch: self.epoch, after: after.as_deref(), window, room: self.room };
        read(&mut self.server, &request).await
    }

    /// The next window of the collector. Whatever the answer says has to be true.
    async fn poll(&mut self) -> Covered {
        let until = self.server.now;
        let from = self.last_until.map_or(until - TimeDelta::minutes(5), |last| last - WRITTEN_AFTER);
        let so_far = self.server.so_far();
        let covered = self.read((from, until)).await.unwrap();
        self.position = covered.next.clone();
        let steps: Vec<_> = self.server.asked[so_far.0..].iter().map(ToString::to_string).collect();
        self.trail.push(format!(
            "{from} to {until}: {} deadlocks, unread since {:?}, a gap until {:?}\n    {}\n    {}",
            covered.events.len(),
            covered.read_until,
            covered.retained_from,
            steps.join("\n    "),
            brief(&self.position().walk)
        ));
        let read = self.server.one_read(so_far, self.room.steps, self.room.bytes);
        read.unwrap_or_else(|why| panic!("{why} {}", self.trail()));
        let bytes = self.position.as_ref().unwrap().len();
        assert!(bytes <= MOST_KEPT_BYTES, "{bytes}");
        for event in &covered.events {
            let time = at(&event.at);
            assert!((from..until).contains(&time), "{time} in {from} to {until}");
            for id in event.ids() {
                assert!(self.told.iter().all(|(_, told)| told != id), "a deadlock came twice: {time}{}", self.trail());
                self.told.push((time, id.to_owned()));
            }
        }
        let read_until = covered.read_until.as_deref().map_or(until, at);
        assert!(from <= read_until && read_until <= until);
        self.last_until = self.last_until.max(Some(read_until));
        self.gap = covered.retained_from.as_deref().map(at).or(self.gap);
        self.began = self.began.or(Some(from)).max(self.gap);
        self.check();
        covered
    }

    /// Whatever happened before the next window was told, or it's a gap.
    fn check(&self) {
        let (Some(began), Some(last)) = (self.began, self.last_until) else { return };
        let mut told: Vec<_> = self.told.iter().map(|(at, _)| *at).collect();
        told.sort_unstable();
        let happened = [self.server.happened(DEADLOCK), self.server.removed(DEADLOCK)].concat();
        let mut happened: Vec<_> = happened.into_iter().map(|event| shown(event.at)).collect();
        happened.sort_unstable();
        let number =
            |all: &[DateTime<Utc>], it| all.partition_point(|at| *at <= it) - all.partition_point(|at| *at < it);
        for event in happened.iter().filter(|event| (began..last - WRITTEN_AFTER).contains(*event)) {
            let is_told = number(&told, *event) == number(&happened, *event);
            assert!(is_told, "nobody said that {event} is missing: {began} to {last}{}", self.trail());
        }
    }

    async fn polls_until_the_newest(&mut self) -> usize {
        let newest = self.server.happened(DEADLOCK).iter().map(|event| shown(event.at)).max();
        for polls in 1..=20 {
            self.poll().await;
            if self.told.iter().map(|(at, _)| *at).max() == newest {
                return polls;
            }
            self.server.wait(TimeDelta::minutes(5));
        }
        panic!("the newest deadlock never comes");
    }

    /// Reads until every deadlock was told.
    async fn poll_until_nothing_waits(&mut self) -> usize {
        // Each full answer needs a poll of its own. The others are for files that end, for places that the read has to find and
        // for a slow server. Nearly all of the histories below need less than 30 of them, and one needed 123.
        let happened = self.server.happened(DEADLOCK).len();
        for polls in 1..=300 + happened.div_ceil(self.room.deadlocks) {
            self.server.wait(TimeDelta::minutes(5));
            if self.poll().await.read_until.is_none() {
                return polls;
            }
        }
        panic!("it never comes to an end: {} of {happened}{}", self.told.len(), self.trail());
    }

    /// The last polls.
    fn trail(&self) -> String {
        let last = &self.trail[self.trail.len().saturating_sub(12)..];
        last.iter().map(|poll| format!("\n  {poll}")).collect()
    }

    fn position(&self) -> Position {
        serde_json::from_str(self.position.as_ref().unwrap()).unwrap()
    }
}

fn utc(at: DateTime<Utc>) -> String {
    shown(at).to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// How many seconds before noon the deadlocks of an answer happened. The clock of the server also runs during a read.
fn ago(covered: &Covered) -> Vec<i64> {
    covered.events.iter().map(|event| (at(NOON) - at(&event.at)).as_seconds_f64().round() as i64).collect()
}

/// SQL Server hands over what it collected after two minutes, so the last poll couldn't have seen this deadlock.
#[tokio::test]
async fn a_deadlock_that_reaches_the_file_115_seconds_late_is_found_by_the_next_poll() {
    let mut polls = Polls::new();
    polls.write(&[50]);
    let first = polls.poll().await;
    assert_eq!((ago(&first), first.read_until, first.retained_from), (vec![50], None, None));
    polls.server.wait(TimeDelta::minutes(1));
    polls.write(&[115]);
    let asked = polls.server.asked.len();
    let second = polls.poll().await;
    assert_eq!((ago(&second), second.read_until, second.retained_from), (vec![55], None, None));
    let known = polls.server.first_block();
    assert_eq!(polls.server.asked[asked].after, Some(known), "it goes on behind the block that it knows");
}

/// After a restart no place means anything, and the poll goes back by time. The window then reaches into the last one.
#[tokio::test]
async fn a_deadlock_in_two_windows_counts_once_also_after_a_restart_or_when_its_file_is_gone() {
    for change in ["nothing", "restart", "file"] {
        let mut polls = Polls::new();
        polls.write(&[50]);
        assert_eq!(ago(&polls.poll().await), [50]);
        polls.server.wait(TimeDelta::minutes(1));
        let known = polls.server.happened(DEADLOCK)[0].clone();
        match change {
            "restart" => polls.epoch = "second start",
            "file" => {
                // A copy of the event is in the next file, and the old one is gone.
                polls.server.begin_file();
                polls.server.write(vec![known]);
                polls.server.remove_the_oldest_file();
            }
            _ => {}
        }
        polls.write(&[30]);
        assert_eq!(ago(&polls.poll().await), [-30], "{change}");
        polls.server.wait(TimeDelta::minutes(30));
        polls.poll().await;
        assert!(polls.position().delivered.is_empty(), "what is too old for the next window isn't kept");
    }
}

/// Only a deadlock with the same clocks counts as delivered. If a graph has none, the time of its event decides.
#[tokio::test]
async fn two_deadlocks_of_the_same_sessions_a_minute_apart_both_arrive() {
    let without_clocks = |graph: &str| {
        let graph =
            graph.replace("lasttranstarted=", "not-a-clock=").replace("lastbatchstarted=", "not-a-clock-either=");
        assert!(!graph.contains("started="), "{graph}");
        graph
    };
    let first = whole_graph("A7");
    let next = first.replace("2026-10-11T12:04:", "2026-10-11T12:05:");
    for (first, next) in [(first.clone(), next.clone()), (without_clocks(&first), without_clocks(&next))] {
        let mut polls = Polls::new();
        let event = |at, graph: &str| Happened { name: DEADLOCK, at, xml: event_of(&utc(at), graph) };
        let noon = polls.server.now;
        polls.server.write(vec![event(noon - TimeDelta::seconds(50), &first)]);
        assert_eq!(ago(&polls.poll().await), [50]);
        polls.server.wait(TimeDelta::minutes(1));
        polls.server.write(vec![event(noon + TimeDelta::seconds(10), &next)]);
        // The server has started again, so the poll goes back by time and finds the first one once more.
        polls.epoch = "second start";
        assert_eq!(ago(&polls.poll().await), [-10], "the first one was there already");
    }
}

/// The driver drops an answer above its own limit as a whole, however many bytes the read may take in all.
#[tokio::test]
async fn a_small_deadlock_fits_into_a_small_answer() {
    for answer_bytes in [32 * 1024, 128 * 1024, 256 * 1024, 4 * 1024 * 1024] {
        for kind in ["x", "漢"] {
            let mut polls = Polls::new();
            polls.take_answers_of(answer_bytes);
            for seconds in [50, 40, 30, 20] {
                // The graph has the value six times.
                let at = polls.server.now - TimeDelta::seconds(seconds);
                let deadlock = polls.deadlock(at, &kind.repeat(700));
                polls.server.write(vec![deadlock]);
            }
            polls.poll().await;
            polls.poll_until_nothing_waits().await;
            assert_eq!((polls.told.len(), polls.began), (4, Some(at(NOON) - TimeDelta::minutes(5))), "{answer_bytes}");
        }
    }
}

/// Whoever comes behind it must not wait forever.
#[tokio::test]
async fn only_a_deadlock_that_fits_into_no_answer_of_its_own_is_left_out_and_named() {
    // An answer has room for 85,712 characters of one. The first one can fill it, and then it ends with the one that never
    // fits.
    for (first, characters, is_there) in [(0, 85_000, true), (0, 87_000, false), (85_600, 87_000, false)] {
        let mut polls = Polls::new();
        polls.take_answers_of(256 * 1024);
        polls.write_sized(&[(50, first), (40, characters), (30, 0)]);
        polls.poll().await;
        polls.poll_until_nothing_waits().await;
        assert_eq!(polls.told_ago(), if is_there { vec![50, 40, 30] } else { vec![50, 30] });
        let past = at(NOON) - TimeDelta::seconds(40) + SHOWN;
        assert_eq!(polls.gap, (!is_there).then_some(past), "{first} and {characters}");
    }
}

/// Every answer has room for one of these. Each of them comes, whatever block it's in, and nothing counts as missing.
#[tokio::test]
async fn deadlocks_that_need_an_answer_of_their_own_all_come() {
    let mut polls = Polls::new();
    polls.take_answers_of(256 * 1024);
    polls.write_sized(&[(50, 60_000), (40, 60_000), (30, 60_000)]);
    polls.write_sized(&[(20, 60_000), (10, 60_000)]);
    polls.poll().await;
    polls.poll_until_nothing_waits().await;
    assert_eq!((polls.told_ago(), polls.gap), (vec![50, 40, 30, 20, 10], None));
}

/// The IDs that a read remembers once took the room of a large one, so a storm of deadlocks lost it for good.
#[tokio::test]
async fn a_large_deadlock_still_fits_after_a_storm_of_small_ones() {
    let mut polls = Polls::new();
    polls.storm(TimeDelta::minutes(4), 600, 600);
    let now = polls.server.now;
    let large = polls.deadlock(now, &"x".repeat(100_000));
    polls.server.write(vec![large]);
    polls.server.wait(TimeDelta::seconds(1));
    polls.poll().await;
    polls.poll_until_nothing_waits().await;
    assert_eq!((polls.told.len(), polls.began), (601, Some(at(NOON) + TimeDelta::seconds(1) - TimeDelta::minutes(5))));
}

/// SQL Server 2022 wrote reports of 135,000 characters for ten sessions that waited for each other, and five of them into one
/// block. An earlier storm that nobody has read yet can be in front of them.
#[tokio::test]
async fn the_first_read_after_a_storm_has_the_newest_deadlock() {
    for (now, returning) in [(NOON, 2), (NOON, 12), (WITHOUT_A_VALUE, 2), (WITHOUT_A_VALUE, 12)] {
        // Others can still be written that happened in the very moment in which a read asks for the time. So the last one of a
        // storm that ends in that moment is for the next read.
        for (earlier, times, pause) in
            [(0, 8, 1), (40, 8, 1), (0, 40, 1), (0, 200, 1), (0, 40, 0), (40, 40, 0), (0, 200, 0)]
        {
            let mut polls = Polls::on(FileServer::new(now));
            polls.server.returning = Duration::from_millis(returning);
            polls.poll().await;
            polls.server.wait(TimeDelta::minutes(5));
            if earlier > 0 {
                polls.storm_of_large(earlier);
                polls.server.wait(TimeDelta::seconds(1));
                polls.poll().await;
                polls.server.wait(TimeDelta::minutes(5));
            }
            polls.storm_of_large(times);
            polls.server.wait(TimeDelta::seconds(pause));
            let reads = polls.polls_until_the_newest().await;
            let most = if pause == 0 { 2 } else { 1 };
            assert!(reads <= most, "{now}, {returning} ms, {earlier}, {times}: {reads}{}", polls.trail());
            polls.poll_until_nothing_waits().await;
            assert_eq!(polls.told.len() as i64, earlier + times);
        }
    }
}

/// Somebody measured with `dev/measure_investigations.py` what these questions cost and approved it, so other ones have to be
/// measured again. Each number is one read, a minute after the one before.
#[tokio::test]
async fn the_read_asks_as_often_as_when_its_cost_was_approved() {
    let mut asked = Vec::new();
    for (storm, times) in [("none", 0), ("small", 8), ("large", 200)] {
        let mut polls = Polls::new();
        polls.poll().await;
        polls.server.wait(TimeDelta::minutes(5));
        polls.storm_of_large(times);
        polls.server.wait(TimeDelta::seconds(1));
        let mut questions = Vec::new();
        for _ in 0..5 {
            let (before, _) = polls.server.so_far();
            polls.poll().await;
            questions.push(polls.server.so_far().0 - before);
            polls.server.wait(TimeDelta::minutes(1));
        }
        asked.push((storm, questions));
    }
    let measured = [("none", [1, 1, 1, 1, 1]), ("small", [2, 1, 1, 1, 1]), ("large", [8, 5, 7, 6, 4])];
    assert_eq!(asked, measured.map(|(storm, questions)| (storm, questions.to_vec())));
}

/// Newer deadlocks keep coming, so those from the beginning of the storm wait read after read until SQL Server removes their
/// files. Each answer says since when some are unread, and the first one after that says what is gone.
#[tokio::test]
async fn deadlocks_that_wait_for_newer_ones_until_their_file_is_gone_are_named_in_each_answer() {
    for now in [NOON, WITHOUT_A_VALUE] {
        let mut polls = Polls::on(FileServer::new(now));
        polls.server.returning = Duration::from_millis(12);
        polls.poll().await;
        for poll in 0..9 {
            polls.server.wait(TimeDelta::minutes(5));
            polls.server.begin_file();
            let is_removed = poll == 5;
            for _ in 0..if is_removed { 3 } else { 0 } {
                polls.server.remove_the_oldest_file();
            }
            polls.storm_of_large(100);
            let newest = polls.server.now;
            polls.server.wait(TimeDelta::seconds(1));
            let covered = polls.poll().await;
            let told: BTreeSet<_> = polls.told.iter().map(|(at, _)| *at).collect();
            assert!(told.contains(&newest), "{poll}: {}", polls.trail());
            let unread = |events: Vec<&Happened>| {
                events.into_iter().map(|event| event.at).filter(|at| !told.contains(at)).collect::<Vec<_>>()
            };
            let waits = unread(polls.server.happened(DEADLOCK)).into_iter().min().expect("too many for one read");
            let read_until = covered.read_until.as_deref().map(at).expect("some are unread");
            assert!(read_until <= waits, "{poll}: {read_until}, {waits}{}", polls.trail());
            assert_eq!(covered.retained_from.is_some(), is_removed, "{poll}: {}", polls.trail());
            if is_removed {
                let gone = unread(polls.server.removed(DEADLOCK)).into_iter().max().expect("nobody read all of them");
                assert!(polls.gap.is_some_and(|gap| gone < gap && gap <= read_until), "{gone}{}", polls.trail());
            }
        }
    }
}

/// Beside busy processors each graph takes 12 ms, so a read has time for about 40 of them. In a storm the newest deadlock
/// still says who is waiting for whom right now.
#[tokio::test]
async fn the_newest_deadlock_of_a_storm_that_goes_on_is_there_after_two_reads_at_most() {
    for times in [50, 500, 2_000] {
        for in_a_block in [1, 40] {
            let mut polls = Polls::new();
            for poll in 0..12 {
                // The first window begins five minutes before the read.
                polls.storm(TimeDelta::seconds(290), times, in_a_block);
                // One of this very moment waits for the next window.
                polls.server.wait(TimeDelta::seconds(1));
                let reads = polls.polls_until_the_newest().await;
                assert!(reads <= 2, "{times} in blocks of {in_a_block}, poll {poll}: {reads}");
                polls.server.wait(TimeDelta::minutes(5));
            }
            assert!(polls.server.asked.iter().all(|asked| asked.was_in_time));
            if times < 2_000 {
                let more = polls.poll_until_nothing_waits().await;
                println!("{times} in blocks of {in_a_block}: nothing waits after {more} more polls");
                assert_eq!(polls.told.len(), 12 * times as usize);
            }
        }
    }
}

/// The server has thrown away the file with the position, or never had an older one.
#[tokio::test]
async fn the_time_that_no_file_covers_is_named_and_the_deadlocks_that_are_left_are_still_told() {
    let mut polls = Polls::new();
    polls.write(&[50]);
    polls.poll().await;
    polls.server.wait(TimeDelta::minutes(5));
    polls.write(&[100]);
    let began = polls.server.now;
    polls.server.begin_file();
    polls.write(&[0]);
    polls.server.remove_the_oldest_file();
    polls.server.wait(TimeDelta::minutes(1));
    let covered = polls.poll().await;
    // The file that is gone could have more of the millisecond in which the next one began.
    assert_eq!((ago(&covered), covered.retained_from), (vec![-300], Some((began + SHOWN).to_rfc3339())));
    // Before its first read, a collector has nothing to miss.
    let mut first = Polls::new();
    first.write(&[50]);
    assert_eq!(first.poll().await.retained_from, None);
}

/// A block isn't in the order of time. A deadlock that got no room can be earlier than one that did, and whoever reads the
/// answer has to learn that everything from there on is still open.
#[tokio::test]
async fn an_answer_is_complete_only_up_to_the_earliest_deadlock_that_got_no_room() {
    for waiting in [50, 20] {
        let mut polls = Polls::new();
        polls.room.deadlocks = 1;
        polls.write_sized(&[(49, 1024), (waiting, 1024)]);
        let covered = polls.poll().await;
        let complete_up_to = covered.read_until.as_deref().map(|until| (at(NOON) - at(until)).num_seconds());
        let is_told = complete_up_to.is_some_and(|ago| ago >= waiting);
        assert!(ago(&covered) == [49] && is_told, "{waiting}: {}", polls.trail());
        polls.poll_until_nothing_waits().await;
        assert_eq!(polls.told_ago().len(), 2, "{waiting}: {}", polls.trail());
    }
}

/// A deadlock of this second may have others behind it that aren't written yet, so it waits for the next window.
#[tokio::test]
async fn a_deadlock_after_the_window_stays_in_the_file_for_the_next_poll() {
    let mut polls = Polls::new();
    polls.write(&[50, 5]);
    let noon = polls.server.now;
    let first = polls.read((noon - TimeDelta::minutes(5), noon - TimeDelta::seconds(10))).await.unwrap();
    assert_eq!((ago(&first), &first.read_until), (vec![50], &None));
    polls.position = first.next;
    let second = polls.read((noon - TimeDelta::seconds(190), noon + TimeDelta::seconds(50))).await.unwrap();
    assert_eq!((ago(&second), &second.read_until), (vec![5], &None));
}

/// Somebody can have told the session to collect for ten minutes. The time that a late deadlock can still come from doesn't
/// count as read then, so the next window has it.
#[tokio::test]
async fn a_deadlock_comes_as_late_as_the_session_may_write_it() {
    for lists_its_files in [true, false] {
        let mut polls = Polls::new();
        polls.server.lists_its_files = lists_its_files;
        polls.log = Log::configured("system_health.xel", 600_000).unwrap();
        polls.write(&[50]);
        for _ in 0..15 {
            polls.poll().await;
            polls.server.wait(TimeDelta::minutes(1));
        }
        polls.write(&[590]);
        polls.poll().await;
        polls.server.wait(TimeDelta::minutes(1));
        polls.poll().await;
        assert_eq!((polls.told.len(), polls.gap), (2, None), "{lists_its_files}: {}", polls.trail());
    }
}

/// With room for one deadlock, a poll brings one, and none is lost between two polls.
#[tokio::test]
async fn a_full_answer_is_continued_by_the_next_poll() {
    for in_a_block in [1, 5] {
        let mut polls = Polls::new();
        polls.room.deadlocks = 1;
        polls.storm(TimeDelta::minutes(4), 5, in_a_block);
        polls.server.wait(TimeDelta::seconds(1));
        let first = polls.poll().await;
        assert!(first.events.len() == 1 && first.read_until.is_some());
        let more = polls.poll_until_nothing_waits().await;
        assert!(polls.told.len() == 5 && more <= 8, "{more}");
    }
}

/// Without a list of its files, the server reads all of them, and no place says where to go on.
#[tokio::test]
async fn a_server_that_lists_no_files_is_read_by_time_and_repeats_nothing() {
    let mut polls = Polls::new();
    polls.server.lists_its_files = false;
    polls.write(&[50]);
    assert_eq!(ago(&polls.poll().await), [50]);
    polls.server.wait(TimeDelta::minutes(1));
    assert!(polls.poll().await.events.is_empty());
    polls.storm(TimeDelta::minutes(1), 300, 40);
    polls.server.wait(TimeDelta::seconds(1));
    assert!(polls.polls_until_the_newest().await <= 2);
    polls.poll_until_nothing_waits().await;
    assert_eq!(polls.told.len(), 301);
}

/// Such a server gives the same first deadlocks of a millisecond to every read. There can be more than one read has time for,
/// and then nobody ever gets the others. They must not hold up everything else, and somebody has to say it.
#[tokio::test]
async fn a_server_that_lists_no_files_ends_with_a_gap_where_too_many_happened_at_once() {
    let mut polls = Polls::new();
    polls.server.lists_its_files = false;
    polls.write(&[200]);
    polls.storm(TimeDelta::zero(), 150, 40);
    let storm = shown(polls.server.now);
    polls.server.wait(TimeDelta::minutes(1));
    polls.write(&[0]);
    polls.server.wait(TimeDelta::seconds(1));
    polls.poll().await;
    let more = polls.poll_until_nothing_waits().await;
    let of_the_storm = polls.told.iter().filter(|(at, _)| *at == storm).count();
    assert!(more <= 8 && (40..150).contains(&of_the_storm), "{more} more reads, {of_the_storm} deadlocks");
    assert_eq!(polls.told.len(), of_the_storm + 2, "those before and after it");
    assert_eq!(polls.began, Some(storm + SHOWN));
}

/// Culprit doesn't ask a Managed Instance for its files, and nobody has measured the reads there. `poll` holds the limits for
/// questions and bytes, and the time has to be the same, too.
#[tokio::test]
async fn a_server_that_lists_no_files_is_not_read_for_longer() {
    for lists_its_files in [true, false] {
        for now in [NOON, WITHOUT_A_VALUE] {
            let mut polls = Polls::on(FileServer::new(now));
            polls.server.lists_its_files = lists_its_files;
            polls.server.returning = Duration::from_millis(12);
            polls.poll().await;
            polls.server.wait(TimeDelta::minutes(5));
            polls.storm_of_large(200);
            polls.storm(TimeDelta::seconds(20), 400, 40);
            polls.server.wait(TimeDelta::seconds(1));
            for poll in 0..6 {
                let began = polls.server.now();
                polls.poll().await;
                let took = polls.server.now() - began;
                assert!(
                    took <= Duration::from_secs(1),
                    "{lists_its_files} {now}, poll {poll}: {took:?} {}",
                    polls.trail()
                );
                polls.server.wait(TimeDelta::minutes(1));
            }
        }
    }
}

/// A position has only room for the last few hundred deadlocks. An older one can still be in a time that such a server is
/// asked for again.
#[tokio::test]
async fn a_server_that_lists_no_files_repeats_nothing_after_hundreds_of_newer_ones() {
    let mut polls = Polls::new();
    polls.server.lists_its_files = false;
    (polls.server.returning, polls.server.opening) = (Duration::from_millis(12), Duration::from_millis(200));
    for _ in 0..20 {
        polls.storm(TimeDelta::seconds(290), 60, 10);
        polls.server.wait(TimeDelta::seconds(1));
        polls.poll().await;
        polls.server.wait(TimeDelta::minutes(5));
    }
    let more = polls.poll_until_nothing_waits().await;
    println!("{} deadlocks after {more} more polls", polls.told.len());
    assert_eq!(polls.told.len(), 20 * 60);
}

/// Somebody else's text, or one from an older collector, is no position. The time decides then.
#[tokio::test]
async fn an_unreadable_position_reads_by_time() {
    for position in ["elsewhere", r#"{"epoch":"first start","file":null,"after":512,"done":0,"delivered":[]}"#] {
        let mut polls = Polls::new();
        polls.position = Some(position.into());
        polls.write(&[600, 50]);
        assert_eq!(ago(&polls.poll().await), [50]);
        assert_eq!(polls.position().epoch, "first start");
    }
}

/// The places can be wrong: somebody can delete a file and make another one of the same name. A read that fails keeps
/// them, so all others would fail, too.
#[tokio::test]
async fn a_place_that_the_server_refuses_makes_the_read_go_by_time() {
    let mut polls = Polls::new();
    polls.write(&[50]);
    polls.poll().await;
    polls.server.wait(TimeDelta::minutes(1));
    let block = polls.server.first_block();
    polls.position = polls.position.map(|position| position.replace(&block.to_string(), &(block + 1).to_string()));
    polls.write(&[10]);
    assert_eq!(ago(&polls.poll().await), [-50]);
    assert!(polls.server.asked.iter().any(|asked| asked.after == Some(block + 1)), "{:?}", polls.server.asked);
}

/// The next file begins in the very millisecond of a storm, and SQL Server removes the one with the storm before a read had
/// time for all of it. The gap once ended where the next file begins, so the deadlocks of this millisecond counted as told.
#[tokio::test]
async fn a_deadlock_of_the_millisecond_in_which_the_next_file_begins_is_not_lost_without_a_word() {
    for epoch in ["first start", "second start"] {
        let mut polls = Polls::new();
        polls.storm(TimeDelta::zero(), 150, 50);
        let storm = shown(polls.server.now);
        polls.server.begin_file();
        polls.server.wait(TimeDelta::minutes(1));
        polls.poll().await;
        let told = polls.told.len();
        assert!((1..150).contains(&told), "{told}");
        polls.server.remove_the_oldest_file();
        // After a restart the read has no place in the files, and goes by the window.
        polls.epoch = epoch;
        polls.server.wait(TimeDelta::minutes(1));
        polls.poll().await;
        assert_eq!((polls.told.len(), polls.gap), (told, Some(storm + SHOWN)), "{epoch}");
    }
}

/// SQL Server goes on writing while it lists its files, and on Windows also between the look into a file and the list. Then
/// the size is from before that, so the block isn't in front of the end that the poll goes on from.
#[tokio::test]
async fn a_deadlock_that_happens_while_the_server_lists_its_files_is_told_once() {
    let cases = [Kind::Linux, Kind::Windows].into_iter().flat_map(|kind| [(kind, false), (kind, true)]);
    for ((kind, begins_a_file), others) in cases.flat_map(|case| [(case, 0), (case, 150)]) {
        let mut polls = Polls::new();
        polls.server.is_on(kind);
        polls.write(&[50]);
        polls.poll().await;
        polls.server.wait(TimeDelta::minutes(5));
        polls.storm(TimeDelta::minutes(1), others, 10);
        polls.server.wait(TimeDelta::seconds(1));
        let late = polls.deadlock(polls.server.now - TimeDelta::seconds(100), "x");
        polls.server.while_it_lists = Some(Meanwhile { begins_a_file, events: vec![late] });
        polls.poll().await;
        polls.poll_until_nothing_waits().await;
        assert_eq!((polls.told.len(), polls.gap), (others as usize + 2, None), "{kind:?}, {begins_a_file}, {others}");
    }
}

/// The next window begins with what waits, so the collector only sees the part of a gap that is behind that. Whoever keeps the
/// gap until everything before its end was read loses its front.
#[tokio::test]
async fn a_gap_is_told_before_the_window_goes_on_behind_its_front() {
    let mut polls = Polls::new();
    // Fewer than a collector takes, so that a small storm is more than one read brings.
    polls.room.deadlocks = 3;
    polls.write(&[50]);
    polls.poll().await;
    polls.server.wait(TimeDelta::minutes(10));
    // Nobody ever sees this one.
    polls.write(&[400]);
    polls.server.begin_file();
    polls.server.remove_the_oldest_file();
    let began = polls.server.now;
    // These happened before their file began, and take several polls.
    polls.storm(TimeDelta::minutes(1), 10, 10);
    polls.server.wait(TimeDelta::minutes(1));
    let first = polls.poll().await;
    assert!(first.read_until.is_some(), "some of them wait");
    assert!(first.retained_from.is_some(), "the gap in front of them is told: {}", polls.trail());
    polls.poll_until_nothing_waits().await;
    assert_eq!((polls.told.len(), polls.gap), (11, Some(began + SHOWN)));
}

/// Deadlocks of one moment can stand in one block. If some of them have to wait for the next window, that part of the files
/// brings all of them, and the part behind those that were read brings the rest once more in the same read.
#[tokio::test]
async fn deadlocks_of_one_moment_come_once_when_only_some_of_them_had_to_wait() {
    // This server has time for about 75 events of a block in one answer. Nobody ever sees those behind them, and the answer
    // has to say so.
    let cases = [
        (20, 12, true),
        (60, 12, true),
        (100, 12, false),
        (150, 12, false),
        (20, 25, true),
        (60, 25, false),
        (150, 1, true),
    ];
    for (times, returning, has_time) in cases {
        let mut polls = Polls::new();
        polls.server.returning = Duration::from_millis(returning);
        polls.write(&[50]);
        polls.poll().await;
        polls.server.wait(TimeDelta::minutes(5));
        // They happen in the moment that the window ends with.
        polls.storm(TimeDelta::zero(), times, 150);
        let first = polls.poll().await;
        assert!(first.events.is_empty(), "{times}, {returning}");
        polls.poll_until_nothing_waits().await;
        let all = times as usize + 1;
        assert_eq!((polls.told.len() == all, polls.gap.is_none()), (has_time, has_time), "{times}, {returning}");
    }
}

/// The first read once said nothing about it.
#[tokio::test]
async fn a_first_read_says_since_when_the_files_go_back() {
    for (lists_its_files, is_removed) in [(true, false), (true, true), (false, false), (false, true)] {
        let mut polls = Polls::new();
        polls.server.lists_its_files = lists_its_files;
        polls.write(&[200]);
        polls.server.wait(TimeDelta::seconds(1));
        polls.server.begin_file();
        polls.write(&[0]);
        polls.server.wait(TimeDelta::minutes(1));
        if is_removed {
            polls.server.remove_the_oldest_file();
        }
        let began = at(NOON) + TimeDelta::seconds(1);
        // Without a list, only the first event says when the files began. Others can have happened before it.
        let known = if lists_its_files { began + SHOWN } else { polls.server.now };
        let covered = polls.poll().await;
        assert_eq!(polls.gap, is_removed.then_some(known), "{lists_its_files}");
        assert_eq!(covered.events.len(), 2 - usize::from(is_removed), "{lists_its_files}");
    }
}

/// Such a server doesn't say either that it removed a file. What nobody had read of it was once lost without a word.
#[tokio::test]
async fn a_server_that_lists_no_files_names_the_gap_when_a_file_is_gone_that_nobody_had_read_to_its_end() {
    for is_read in [false, true] {
        let mut polls = Polls::new();
        polls.server.lists_its_files = false;
        polls.storm(TimeDelta::minutes(4), 300, 10);
        polls.server.wait(TimeDelta::seconds(1));
        polls.poll().await;
        assert!(polls.told.len() < 300, "{}", polls.told.len());
        if is_read {
            polls.poll_until_nothing_waits().await;
            assert_eq!(polls.told.len(), 300);
        }
        polls.server.wait(TimeDelta::minutes(5));
        polls.server.begin_file();
        polls.write(&[60]);
        polls.poll().await;
        // The first event of a file can have waited for three minutes. Only then nobody can have missed the end of the other.
        polls.server.wait(TimeDelta::minutes(5));
        polls.poll().await;
        let told = polls.told.len();
        polls.server.wait(TimeDelta::minutes(5));
        polls.server.remove_the_oldest_file();
        polls.write(&[60]);
        polls.poll().await;
        polls.poll_until_nothing_waits().await;
        assert_eq!((polls.told.len(), polls.gap.is_some()), (told + 1, !is_read), "{:?}", polls.gap);
    }
}

/// Files that end and vanish, storms, deadlocks that SQL Server writes late, a server that starts again or is slow.
/// `poll` checks that no deadlock comes twice, and that none is missing without a gap.
async fn anything_happens(history: u64, kind: Kind) {
    let mut chance = history;
    let mut one_of = |all: &[i64]| {
        chance = chance.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        all[((chance >> 33) % all.len() as u64) as usize]
    };
    let mut polls = Polls::new();
    polls.server.is_on(if one_of(&[0, 1, 1, 1]) == 1 { kind } else { Kind::WithoutAList });
    polls.room.deadlocks = one_of(&[50, 50, 3]) as usize;
    polls.server.begin_file();
    for _ in 0..one_of(&[4, 8, 12]) {
        for _ in 0..one_of(&[0, 1, 2]) {
            let during = TimeDelta::seconds(one_of(&[0, 60, 170]));
            polls.storm(during, one_of(&[1, 3, 30, 150]) as i32, one_of(&[1, 10, 150]) as usize);
            match one_of(&[0, 1, 2, 3, 4, 5, 6]) {
                0 => drop(polls.server.begin_file()),
                1 => polls.server.remove_the_oldest_file(),
                2 => polls.write(&[one_of(&[1, 60, 119])]),
                3 => polls.epoch = "second start",
                4 => {
                    let events = vec![polls.deadlock(polls.server.now, "x")];
                    polls.server.while_it_lists = Some(Meanwhile { begins_a_file: one_of(&[0, 1]) == 1, events });
                }
                _ => {}
            }
            polls.server.wait(TimeDelta::seconds(1));
        }
        polls.server.returning = Duration::from_millis(one_of(&[1, 12, 25]) as u64);
        polls.server.opening = Duration::from_millis(one_of(&[4, 60, 200]) as u64);
        polls.poll().await;
        polls.server.wait(TimeDelta::seconds(one_of(&[60, 300, 300, 3_600])));
    }
    (polls.server.returning, polls.server.opening) = (Duration::from_millis(12), Duration::from_millis(60));
    polls.poll_until_nothing_waits().await;
}

#[test]
fn whatever_happens_between_the_polls_no_deadlock_comes_twice_or_is_silently_missing() {
    none_goes_wrong(200, 50, &[(Kind::Linux, 1137)], anything_happens);
}

/// A collector refuses a longer one, and then every read of this server fails.
#[test]
fn a_position_is_short_whatever_waits() {
    let part = own_part(PATTERN, fixture::FILE);
    assert_eq!(part, "0_132222456000000000");
    let time = 1_797_000_000_000_i64;
    let stretch = json!({
        "path": part, "behind": 1_048_576_000, "from": time, "until": time, "blocks": {"start": 1_048_576_000, "end": i64::MAX},
        "since": time, "before": time, "done": 99_999, "last": 1_048_576_000, "latest": time, "reached": time, "came_since": time,
        "apart": 1_000_000_000_i64, "failed": 2,
    });
    let walk = json!({"newest": stretch, "older": vec![&stretch; 130], "left_out_before": at(NOON), "ended_at": at(NOON), "unlisted_since": at(NOON)});
    let position = Position {
        epoch: "0".repeat(64),
        walk: serde_json::from_value(walk).unwrap(),
        delivered: vec![(time, "0123456789abcdef".into()); REMEMBERED],
        missing: Some(at(NOON)),
        told: Some(at(NOON)),
        ..Position::default()
    };
    let bytes = serde_json::to_string(&position).unwrap().len();
    assert!(bytes <= MOST_KEPT_BYTES, "{bytes}");
}

/// What somebody gets who looks at the last hour, and how long the server worked for it.
async fn somebody_looks(server: &mut FileServer, deadlocks: usize) -> (Newest, Duration) {
    let now = server.now;
    let window = (now - TimeDelta::hours(1), now);
    let found =
        newest(server, &Log::usual(PATTERN), window, system_health::room_for_a_person(deadlocks)).await.unwrap();
    (found, (server.now - now).to_std().unwrap())
}

/// The server returns one deadlock in 25 ms, and a round has 700 ms for its questions.
#[tokio::test]
async fn somebody_who_looks_waits_for_the_newest_deadlocks_and_for_no_older_ones() {
    let mut polls = Polls::new();
    polls.server.returning = Duration::from_millis(25);
    polls.storm(TimeDelta::minutes(5), 400, 1);
    let (found, took) = somebody_looks(&mut polls.server, 10).await;
    assert!(found.events.len() >= 10, "{}", found.events.len());
    assert_eq!(at(&found.events[0].at), at(NOON));
    // All rounds together would need more than four seconds.
    assert!(took < Duration::from_millis(2_500), "{took:?} for {} deadlocks", found.events.len());
}

/// There was one every ten seconds. The first round also brings some that lie before a part that nobody has read yet.
#[tokio::test]
async fn somebody_who_looks_gets_as_many_deadlocks_as_wanted_without_a_gap_between_them() {
    for wanted in [5, 20] {
        let mut polls = Polls::new();
        polls.server.returning = Duration::from_millis(25);
        polls.storm(TimeDelta::minutes(50), 300, 1);
        let (found, _) = somebody_looks(&mut polls.server, wanted).await;
        let Some(UnreadLog::Before { time }) = &found.unread else { panic!("{:?}", found.unread) };
        let without_a_gap = found.events.iter().filter(|event| at(&event.at) >= at(time)).count();
        assert!(without_a_gap >= wanted, "{without_a_gap} of {wanted} since {time}");
    }
}

#[tokio::test]
async fn somebody_who_wants_more_deadlocks_than_there_is_time_for_waits_for_six_rounds() {
    let mut polls = Polls::new();
    polls.server.returning = Duration::from_millis(25);
    polls.storm(TimeDelta::minutes(30), 2_000, 1);
    let (found, took) = somebody_looks(&mut polls.server, 5_000).await;
    let rounds = Duration::from_millis(3_500)..Duration::from_millis(7_000);
    assert!(rounds.contains(&took), "{took:?} for {} deadlocks", found.events.len());
    assert!(found.unread.is_some(), "the others are named as missing");
}

#[tokio::test]
async fn somebody_who_looks_is_told_since_when_the_files_go_back() {
    for is_removed in [false, true] {
        let mut polls = Polls::new();
        polls.write(&[200]);
        polls.server.wait(TimeDelta::seconds(1));
        polls.server.begin_file();
        polls.write(&[0]);
        polls.server.wait(TimeDelta::minutes(1));
        if is_removed {
            polls.server.remove_the_oldest_file();
        }
        let (found, _) = somebody_looks(&mut polls.server, 50).await;
        assert_eq!(found.events.len(), 2 - usize::from(is_removed));
        let since = found.unread.map(|unread| match unread {
            UnreadLog::Before { time } => at(&time),
            other => panic!("{other:?}"),
        });
        assert_eq!(since, is_removed.then_some(at(NOON) + TimeDelta::seconds(1) + SHOWN));
    }
}
