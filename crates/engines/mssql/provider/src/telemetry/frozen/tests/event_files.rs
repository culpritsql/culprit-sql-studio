//! Several reads of one server whose event files fill up between them. The server does with its files what the statement
//! says, except that a number of steps stands for its time. Only a real one can show how long a step takes.
use crate::MssqlProvider;
use crate::read::{ReadError, scripted::scan_provider};
use culprit_model::{Error, ErrorCode, coverage::UnreadLog, time::canonical_time};
use culprit_mssql_knowledge::{
    capture_recipes::DECLARED,
    instance::{self, fixture as server},
    native_failures::{
        extended_events::{ExtendedEventsFrame, MssqlExtendedEventKind},
        reads::{MAX_EVENT_ROWS, NativeFailuresRequest, bounded_budget, fixture},
    },
    row::{NativeRow, Val, replace},
    sql_parameter::SqlParameter,
};
use culprit_protocol::{CollectionBudget, CollectionStop, CollectionSubject};
use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

const OLD: &str = "/var/opt/mssql/log/system_health_0_100.xel";
const NEW: &str = "/var/opt/mssql/log/system_health_0_200.xel";
/// What one step finds before it is made larger.
const FIRST_STEP: usize = 250;

type Place = Option<(String, i64)>;

/// One error, by its number and the buffer that it is in.
#[derive(Clone, Copy)]
struct Failed {
    buffer: i64,
    number: u32,
}

struct Server {
    files: BTreeMap<&'static str, Vec<Failed>>,
    failures: u32,
    /// How many steps one read has time for, after the first one.
    steps: usize,
    started_at: i64,
    name: &'static str,
    refusal: Option<fn() -> ReadError>,
    /// The place that each read began at.
    began: Vec<Place>,
}

/// Ten milliseconds after the one before it.
fn time(number: u32) -> String {
    let (seconds, rest) = (number / 100, number % 100 * 10);
    format!("2026-10-11T{:02}:{:02}:{:02}.{rest:03}0000", seconds / 3600, seconds / 60 % 60, seconds % 60)
}

impl Server {
    fn fails(&mut self, file: &'static str, times: usize) {
        for _ in 0..times {
            self.failures += 1;
            let failed = self.files.entry(file).or_default();
            // Ten of them share a buffer.
            let buffer = (failed.len() as i64 / 10 + 1) * 4_096;
            failed.push(Failed { buffer, number: self.failures });
        }
    }

    fn behind(&self, file: &str, after: Option<i64>) -> Vec<Failed> {
        let failed = self.files.get(file).into_iter().flatten().copied();
        failed.filter(|failed| after.is_none_or(|after| failed.buffer > after)).collect()
    }

    fn newest(&self, most: usize, place: &Place) -> NativeRow {
        let mut found: Vec<(&str, Failed)> = Vec::new();
        let (mut read, mut next, mut unread): (Option<(&str, Option<i64>)>, Place, Option<&str>) = (None, None, None);
        for file in self.files.keys().rev() {
            if found.len() >= most || read.is_some_and(|(_, from)| from.is_some()) {
                break;
            }
            let kept = place.as_ref().filter(|(of, _)| of == file).map(|(_, after)| *after);
            let mut parts = vec![kept];
            if let Some(last) = self.behind(file, kept).get(FIRST_STEP - 1) {
                let (mut after, mut step, mut steps) = (last.buffer, FIRST_STEP, 0);
                let reached_the_end = loop {
                    if steps == self.steps {
                        break false;
                    }
                    (steps, step) = (steps + 1, 1 + 8 * step);
                    let rest = self.behind(file, Some(after));
                    if let Some(last) = rest[..rest.len().min(step)].last() {
                        parts.push(Some(after));
                        after = last.buffer;
                    }
                    if rest.len() < step {
                        break true;
                    }
                };
                if !reached_the_end {
                    (next, unread) = (Some(((*file).to_owned(), after)), Some(*file));
                    break;
                }
            }
            let enough = |from: &&Option<i64>| found.len() + self.behind(file, **from).len() >= most;
            let from = *parts.iter().rev().find(enough).unwrap_or(&kept);
            found.extend(self.behind(file, from).into_iter().map(|failed| (*file, failed)));
            read = Some((file, from));
        }
        found.sort_by_key(|(_, failed)| Reverse(failed.number));
        let row = fixture::newest_events(found.len() as i64);
        let text = |text: &str| Val::Text(text.to_owned());
        let offset = |offset: Option<i64>| offset.map_or(Val::Null, Val::Int);
        let going_on = |next: &Place| {
            let file = next.as_ref().map_or(Val::Null, |(file, _)| text(file));
            [("next_file", file), ("next_after", offset(next.as_ref().map(|(_, after)| *after)))]
        };
        if let Some((file, oldest)) = found.get(most - 1) {
            let window =
                found[..most].iter().filter(|(of, _)| of == file).map(|(_, failed)| failed.buffer).min().unwrap();
            let buffers = found.iter().filter(|(of, _)| of == file).map(|(_, failed)| failed.buffer);
            let from = read.filter(|(of, _)| of == file).and_then(|(_, from)| from);
            let before = buffers.filter(|buffer| *buffer < window).max().or(from);
            let next = before.map(|before| ((*file).to_owned(), before));
            let border =
                [("path", text(file)), ("oldest", text(&time(oldest.number))), ("buffer_before", offset(before))];
            return replace(&replace(&row, &border), &going_on(&next));
        }
        let Some((file, from)) = read else {
            let unread = unread.map_or(Val::Null, text);
            let newest = [("path", Val::Null), ("unread_file", unread), ("unread_bytes", Val::Int(64 << 20))];
            return replace(&replace(&row, &newest), &going_on(&next));
        };
        if let Some(from) = from {
            next = Some((file.to_owned(), from));
        }
        let first = self.behind(file, from).first().map_or(time(self.failures), |failed| time(failed.number));
        let is_part = from.is_some() || unread.is_some();
        let since = if is_part { text(&format!("{first}Z")) } else { Val::Null };
        let border = [("path", text(file)), ("buffer_before", offset(from)), ("read_since", since)];
        replace(&replace(&row, &border), &going_on(&next))
    }

    fn texts(&self, most: usize, path: &str, after: i64, oldest: &str) -> Vec<NativeRow> {
        let files = self.files.keys().filter(|file| **file >= path);
        let mut rows: Vec<_> = files
            .flat_map(|file| {
                let after = (*file == path && after >= 0).then_some(after);
                self.behind(file, after).into_iter().map(|failed| (*file, failed))
            })
            .filter(|(_, failed)| time(failed.number).as_str() >= oldest)
            .collect();
        rows.sort_by_key(|(_, failed)| Reverse(failed.number));
        rows.truncate(most);
        let rows = rows.into_iter().map(|(file, failed)| {
            let at = format!("{}Z", time(failed.number));
            fixture::xel_row(file, failed.buffer, &at, &fixture::error_xml(&at, failed.number, 16, false))
        });
        rows.collect()
    }

    fn answers(&mut self, sql: &str, parameters: &[SqlParameter]) -> Result<Vec<NativeRow>, ReadError> {
        if sql.contains("AS started_at_ticks") {
            return Ok(vec![server::epoch(self.started_at)]);
        }
        if sql.contains("AS file_path_type") {
            return Ok(vec![fixture::sys_health_config()]);
        }
        if sql.contains("AS unread_file") {
            let [SqlParameter::Integer(most), _, _, SqlParameter::Text(file), SqlParameter::Integer(after)] =
                parameters
            else {
                panic!("{parameters:?}")
            };
            let place = (!file.is_empty()).then(|| (file.clone(), *after));
            self.began.push(place.clone());
            return self
                .refusal
                .map_or_else(|| Ok(vec![self.newest(*most as usize, &place)]), |refusal| Err(refusal()));
        }
        if sql.contains("f.event_xml") {
            let [
                SqlParameter::Integer(most),
                _,
                _,
                SqlParameter::Text(path),
                SqlParameter::Integer(after),
                SqlParameter::Text(oldest),
                ..,
            ] = parameters
            else {
                panic!("{parameters:?}")
            };
            return Ok(self.texts(*most as usize, path, *after, oldest));
        }
        Ok(vec![self.identity()])
    }

    fn identity(&self) -> NativeRow {
        replace(&server::metadata(), &[("server_name", Val::Text(self.name.into()))])
    }
}

/// A collector keeps one provider for a server and reads through it again and again.
struct Polls {
    server: Arc<Mutex<Server>>,
    provider: MssqlProvider,
}

fn provider(server: &Arc<Mutex<Server>>) -> MssqlProvider {
    let server = server.clone();
    let answers =
        move |sql: &str, parameters: &[SqlParameter], _: usize| (server.lock().unwrap().answers(sql, parameters), None);
    scan_provider("sql.fixture.invalid", 1433, Arc::new(answers)).unwrap()
}

impl Polls {
    fn of(file: &'static str, failures: usize) -> Self {
        let mut server = Server {
            files: BTreeMap::new(),
            failures: 0,
            steps: 2,
            started_at: 100,
            name: "fixture-machine\\NATIVE",
            refusal: None,
            began: Vec::new(),
        };
        server.fails(file, failures);
        let server = Arc::new(Mutex::new(server));
        Self { provider: provider(&server), server }
    }

    fn change<T>(&self, change: impl FnOnce(&mut Server) -> T) -> T {
        change(&mut self.server.lock().unwrap())
    }

    async fn try_read(&self) -> culprit_model::Result<ExtendedEventsFrame> {
        let identity = self.change(|server| server.identity());
        let resource = instance::observation(&identity).unwrap().identity().unwrap().clone();
        let subject = CollectionSubject::Shared { resource };
        let budget = bounded_budget(&CollectionBudget::default());
        let read = DECLARED.iter().find(|read| read.id == "mssql.native-failures").unwrap();
        let mut capture = self.provider.open_frozen(read, NativeFailuresRequest, &subject, &budget, None).unwrap();
        capture.observe().await
    }

    /// The numbers of the errors that one read found, and what it left out.
    async fn read(&self) -> (Vec<u32>, Option<UnreadLog>) {
        let frame = self.try_read().await.unwrap();
        let numbers = frame.observations.iter().map(|event| match event.kind {
            MssqlExtendedEventKind::ErrorReported { number, .. } => number as u32,
            _ => panic!("{event:?}"),
        });
        (numbers.collect(), frame.unread)
    }

    /// Where the read before this one began.
    fn began(&self) -> Place {
        self.change(|server| server.began.last().unwrap().clone())
    }
}

/// The numbers of the newest failures, the oldest first.
fn newest(last: u32, count: usize) -> Vec<u32> {
    (last + 1 - count as u32..=last).collect()
}

fn since(number: u32) -> Option<UnreadLog> {
    Some(UnreadLog::Before { time: canonical_time(&format!("{}Z", time(number))).unwrap() })
}

#[tokio::test]
async fn a_read_without_enough_time_goes_on_where_it_ended_and_then_has_every_new_failure_at_once() {
    let polls = Polls::of(OLD, 40_000);
    let mut places = Vec::new();
    for _ in 0..2 {
        polls.change(|server| server.fails(OLD, 1));
        let (found, unread) = polls.read().await;
        assert!(found.is_empty() && matches!(unread, Some(UnreadLog::NewestFile { .. })), "{found:?} {unread:?}");
        places.push(polls.began());
    }
    for poll in 3..10 {
        let last = polls.change(|server| {
            server.fails(OLD, 1);
            // Once it's at the end, it no longer matters how large the file is.
            server.steps = if poll == 3 { 2 } else { 0 };
            server.failures
        });
        let expected = newest(last, MAX_EVENT_ROWS);
        assert_eq!(polls.read().await, (expected.clone(), since(expected[0])), "poll {poll}");
        places.push(polls.began());
    }
    assert_eq!(places[0], None);
    assert!(places.is_sorted(), "{places:?}");
}

#[tokio::test]
async fn a_new_file_hides_nothing_of_the_old_one() {
    let polls = Polls::of(OLD, 40_000);
    polls.read().await;
    let last = polls.change(|server| {
        server.fails(NEW, 5);
        server.failures
    });
    assert_eq!(polls.read().await, (newest(last, 5), since(last - 4)), "the old file isn't read to its end yet");
    let whole = newest(last, MAX_EVENT_ROWS);
    assert_eq!(polls.read().await, (whole.clone(), since(whole[0])), "the end of the old file, then the new one");
    assert!(polls.began().is_some_and(|(file, _)| file == OLD));

    // As soon as the new file fills the list by itself, the reads go on in that one.
    for _ in 0..3 {
        let last = polls.change(|server| {
            server.fails(NEW, 200);
            server.failures
        });
        let whole = newest(last, MAX_EVENT_ROWS);
        assert_eq!(polls.read().await, (whole.clone(), since(whole[0])));
    }
    assert!(polls.began().is_some_and(|(file, _)| file == NEW));
}

/// SQL Server removes its oldest files, and one of them can be the file that a read wanted to go on in.
#[tokio::test]
async fn a_read_whose_file_is_gone_begins_with_the_files_that_are_left() {
    let polls = Polls::of(OLD, 40_000);
    polls.read().await;
    let last = polls.change(|server| {
        server.fails(NEW, 5);
        server.files.remove(OLD);
        server.failures
    });
    assert_eq!(polls.read().await, (newest(last, 5), None));
}

/// Another replica, or the same server after a restart, can have a file of the same name with other failures in it.
#[tokio::test]
async fn a_place_is_only_good_for_the_server_that_gave_it() {
    let changes: [fn(&mut Server); 2] =
        [|server| server.started_at = 101, |server| server.name = "other-machine\\NATIVE"];
    for change in changes {
        let polls = Polls::of(OLD, 40_000);
        for is_first in [true, false] {
            polls.read().await;
            assert_eq!(polls.began().is_none(), is_first);
        }
        polls.change(change);
        polls.read().await;
        assert_eq!(polls.began(), None, "the first read of another server");
        polls.read().await;
        assert!(polls.began().is_some());
        // A collector that starts again knows no place.
        let restarted = Polls { provider: provider(&polls.server), server: polls.server.clone() };
        restarted.read().await;
        assert_eq!(restarted.began(), None);
    }
}

#[tokio::test]
async fn a_read_that_ran_out_of_time_keeps_its_place_and_one_that_was_refused_begins_again() {
    let refusals: [(fn() -> ReadError, bool); 2] = [
        (|| ReadError::Stopped(CollectionStop::TimedOut), true),
        (
            || ReadError::Source(Error::new(ErrorCode::QueryFailed, "The offset 4096 is invalid for the log file")),
            false,
        ),
    ];
    for (refusal, keeps) in refusals {
        let polls = Polls::of(OLD, 40_000);
        polls.read().await;
        polls.change(|server| server.refusal = Some(refusal));
        assert!(polls.try_read().await.is_err());
        polls.change(|server| server.refusal = None);
        polls.read().await;
        assert_eq!(polls.began().is_some(), keeps);
    }
}
