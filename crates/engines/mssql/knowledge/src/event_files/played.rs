//! A server that does with its event files what SQL Server does, with a clock of its own. The times are those of a server
//! whose processors are all busy: about 60 ms for each file that it opens and 12 ms for each event that it returns.
use super::fixture::{event_row, file_row, unlisted};
use super::walk::{BEHIND_THE_LAST_STEP, FIRST_EVENT, events_sql, files_sql};
use crate::row::{NativeRow, Val, replace};
use crate::session::{ReadError, ReadResult, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use crate::{instance, native_failures::reads::fixture};
use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use culprit_model::{Error, ErrorCode, parse_utc_instant};
use culprit_protocol::{CollectionStop, SourceShutdown, recipes::ReadUse};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::{self, Display, Formatter},
    ops::Range,
    time::{Duration, Instant},
};

/// The names that a read of event files asks for.
const NAMES: [&str; 3] = ["error_reported", "attention", "xml_deadlock_report"];

/// All files of the session. A server says no folder as long as nobody has configured one.
pub const PATTERN: &str = "system_health_*.xel";

/// One event that SQL Server wrote.
#[derive(Clone, Debug)]
pub struct Happened {
    pub name: &'static str,
    /// The time in the file. The function shows only its whole milliseconds.
    pub at: DateTime<Utc>,
    pub xml: String,
}

/// What SQL Server writes at once. The last block of a real `system_health` had 1.3 MB, for about 300 events of 4 KB.
#[derive(Clone, Debug)]
struct Block {
    offset: i64,
    events: Vec<Happened>,
    /// How far somebody had set the clock back until then. Its events really happened that much later.
    set_back: TimeDelta,
}

impl Block {
    fn ends(&self) -> i64 {
        self.offset + 4_096 * self.events.len().max(1) as i64
    }
}

/// The servers that a history can happen on. They differ in what they say about their files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Linux,
    Windows,
    /// It doesn't list them.
    WithoutAList,
}

/// What SQL Server does while a statement runs.
#[derive(Clone, Debug)]
pub struct Meanwhile {
    /// The file was full.
    pub begins_a_file: bool,
    pub events: Vec<Happened>,
}

/// One statement that asked a file for events, or for a place that no block has.
#[derive(Clone, Debug)]
pub struct Asked {
    pub name: &'static str,
    /// Everything that it said.
    pub question: String,
    pub path: String,
    pub after: Option<i64>,
    /// Whether it asked for the events of a time.
    pub in_window: bool,
    /// How many events it wanted, and how many it skipped in front of them.
    pub most: usize,
    pub done: usize,
    /// How many events the function returned for it. Each of them costs a turn on the processor.
    pub returned: usize,
    pub was_in_time: bool,
}

impl Display for Asked {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let Self { name, path, after, in_window, most, done, returned, was_in_time, .. } = self;
        let file = path.rsplit('_').next().unwrap_or_default();
        write!(
            f,
            "{name} {file} behind {after:?}, in a window {in_window}, {most} after {done}: {returned}, in time {was_in_time}"
        )
    }
}

/// Which events the function returns for a time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Finds {
    /// It compares the bits of the event with those of the value, like SQL Server 2017, 2019 and 2022.
    ByBits,
    /// Those of the time. A value before the year 1601 has no effect, like on SQL Server 2025.
    ByTime,
    /// Those of the time, but also all later ones. No version is known to do that.
    ByItsBeginning,
    /// No value has an effect.
    Everything,
    Nothing,
}

pub struct FileServer {
    files: BTreeMap<String, Vec<Block>>,
    /// When it last wrote into each of them.
    written: BTreeMap<String, DateTime<Utc>>,
    /// The size and the time that the list of a folder has on Windows. They are from the last time that somebody opened the
    /// file or SQL Server closed it.
    listed: BTreeMap<String, (i64, DateTime<Utc>)>,
    /// The events of the files that SQL Server removed.
    removed: Vec<Happened>,
    /// It still has the first file of all. That one began a day before anything that a test writes into it.
    has_the_first_file: bool,
    pub now: DateTime<Utc>,
    set_back: TimeDelta,
    pub opening: Duration,
    pub returning: Duration,
    /// The driver stops a statement after this time, and drops an answer that is larger.
    pub statement_limit: Duration,
    pub answer_limit: usize,
    pub finds: Finds,
    pub lists_its_files: bool,
    /// What it writes while it lists them the next time. The sizes that it says are from before that.
    pub while_it_lists: Option<Meanwhile>,
    pub is_on_windows: bool,
    /// What the instance says about itself, and what its event session does.
    pub identity: NativeRow,
    pub started_at: i64,
    pub configuration: NativeRow,
    /// What the session's configuration is as soon as somebody has looked into the files.
    pub changed_configuration: Option<Vec<NativeRow>>,
    pub refusal: Option<fn() -> ReadError>,
    /// The statements with these numbers fail if they ask for events.
    pub fails: Range<u32>,
    pub asked: Vec<Asked>,
    /// How many bytes all of its answers had.
    sent: usize,
    /// Each event that somebody got: its name, its file, its block and its place in there.
    pub given: BTreeSet<(&'static str, String, i64, usize)>,
    began: Instant,
    clock: Duration,
    queries: u32,
}

impl Happened {
    /// An error whose number says which one it is.
    pub fn error(at: DateTime<Utc>, number: u32) -> Self {
        Self::statement(at, number, "")
    }

    /// An error with the statement that failed.
    pub fn statement(at: DateTime<Utc>, number: u32, statement: &str) -> Self {
        let action =
            format!("<action name=\"sql_text\" package=\"sqlserver\"><value>{statement}</value></action></event>");
        let xml = fixture::error_xml(&utc(at), number, 16, false).replace("</event>", &action);
        Self { name: "error_reported", at, xml }
    }

    pub fn attention(at: DateTime<Utc>, statement: &str) -> Self {
        Self { name: "attention", at, xml: fixture::attention_xml(&utc(at), statement) }
    }

    /// A deadlock, and the statement of one of its two sessions.
    pub fn deadlock(at: DateTime<Utc>, statement: &str) -> Self {
        let process = format!("<process id=\"a\"><inputbuf>{statement}</inputbuf></process>");
        let xml = format!(
            "<event name=\"xml_deadlock_report\" package=\"sqlserver\" timestamp=\"{}\"><data name=\"xml_report\"><value><deadlock><process-list>{process}</process-list></deadlock></value></data></event>",
            utc(at)
        );
        Self { name: "xml_deadlock_report", at, xml }
    }
}

const A_DAY: TimeDelta = TimeDelta::days(1);

impl FileServer {
    pub fn new(now: &str) -> Self {
        Self {
            files: BTreeMap::new(),
            written: BTreeMap::new(),
            listed: BTreeMap::new(),
            removed: Vec::new(),
            has_the_first_file: true,
            now: at(now),
            set_back: TimeDelta::zero(),
            opening: Duration::from_millis(60),
            returning: Duration::from_millis(12),
            statement_limit: Duration::from_millis(1_000),
            answer_limit: 3 * 1024 * 1024,
            finds: Finds::ByBits,
            lists_its_files: true,
            while_it_lists: None,
            is_on_windows: false,
            identity: instance::fixture::metadata(),
            started_at: 100,
            configuration: replace(
                &fixture::sys_health_config(),
                &[
                    ("file_path", Val::Text("system_health.xel".into())),
                    ("file_path_bytes", Val::Int(34)),
                    ("max_file_size_mb", Val::Int(100)),
                    ("max_rollover_files", Val::Int(10)),
                ],
            ),
            changed_configuration: None,
            refusal: None,
            fails: 0..0,
            asked: Vec::new(),
            sent: 0,
            given: BTreeSet::new(),
            began: Instant::now(),
            clock: Duration::ZERO,
            queries: 0,
        }
    }

    pub fn is_on(&mut self, kind: Kind) {
        (self.is_on_windows, self.lists_its_files) = (kind == Kind::Windows, kind != Kind::WithoutAList);
    }

    /// A file that begins now. SQL Server writes only into the newest one.
    pub fn begin_file(&mut self) -> String {
        if let Some((closed, _)) = self.files.last_key_value() {
            self.lists(&closed.clone());
        }
        let folder = if self.is_on_windows { r"C:\Log\" } else { "/var/opt/mssql/log/" };
        let began = if self.files.is_empty() { self.now - A_DAY } else { self.now };
        let began = (began - at("1601-01-01T00:00:00Z")).num_microseconds().unwrap() * 10;
        // The clock of this server only goes on when somebody waits, but no two files begin at the same time.
        let mut paths = (began..).map(|ticks| format!("{folder}system_health_0_{ticks}.xel"));
        let path = paths.find(|path| !self.files.contains_key(path)).unwrap();
        self.files.insert(path.clone(), Vec::new());
        self.written.insert(path.clone(), self.now);
        self.listed.insert(path.clone(), (0, self.now));
        path
    }

    fn size(&self, path: &str) -> i64 {
        self.files[path].last().map_or(self.first_block(), Block::ends)
    }

    /// What stands before it describes the events of the session. These are the numbers of SQL Server 2017 on Linux and of a
    /// small session of SQL Server 2025 on Windows.
    pub fn first_block(&self) -> i64 {
        if self.is_on_windows { 5_632 } else { 98_304 }
    }

    fn lists(&mut self, path: &str) {
        self.listed.insert(path.to_owned(), (self.size(path), self.written[path]));
    }

    pub fn remove_the_oldest_file(&mut self) {
        if self.files.len() > 1
            && let Some((_, blocks)) = self.files.pop_first()
        {
            self.removed.extend(blocks.into_iter().flat_map(|block| block.events));
            self.has_the_first_file = false;
        }
    }

    /// Everything of one buffer.
    pub fn write(&mut self, events: Vec<Happened>) {
        if self.files.is_empty() {
            self.begin_file();
        }
        let first_block = self.first_block();
        let (path, blocks) = self.files.iter_mut().next_back().unwrap();
        self.written.insert(path.clone(), self.now);
        let offset = blocks.last().map_or(first_block, Block::ends);
        blocks.push(Block { offset, events, set_back: self.set_back });
    }

    /// How many questions it got so far, and how many bytes it sent.
    pub fn so_far(&self) -> (usize, usize) {
        (self.asked.len(), self.sent)
    }

    /// How many of them the read had that began there. Whatever is in the files, one read has room for so many steps and bytes,
    /// and it asks nothing twice.
    pub fn one_read(&self, (asked, sent): (usize, usize), steps: u32, bytes: u32) -> Result<(usize, usize), String> {
        let (questions, sent) = (&self.asked[asked..], self.sent - sent);
        for (nth, asked) in questions.iter().enumerate() {
            if let Some(before) = questions[..nth].iter().position(|before| before.question == asked.question) {
                return Err(format!("of {} questions, {before} and {nth} are the same: {asked}", questions.len()));
            }
        }
        if questions.len() > (steps + BEHIND_THE_LAST_STEP) as usize || sent > bytes as usize {
            return Err(format!("{} questions and {sent} bytes are too many", questions.len()));
        }
        Ok((questions.len(), sent))
    }

    /// A time before this one sets the clock back.
    pub fn wait(&mut self, time: TimeDelta) {
        self.set_back += (-time).max(TimeDelta::zero());
        self.now += time;
    }

    /// The events of a name in all files, in the order in which SQL Server wrote them.
    pub fn happened(&self, name: &str) -> Vec<&Happened> {
        let blocks = self.files.values().flatten();
        blocks.flat_map(|block| &block.events).filter(|event| event.name == name).collect()
    }

    /// The event that really happened last, whatever the clock said then. Of several in the same moment it's the one that the
    /// server wrote last.
    pub fn newest(&self, names: &[&str]) -> Option<&Happened> {
        let blocks = self.files.values().flatten();
        let events = blocks.flat_map(|block| block.events.iter().map(|event| (event.at + block.set_back, event)));
        let named = events.filter(|(_, event)| names.contains(&event.name));
        named.max_by_key(|(really, _)| *really).map(|(_, event)| event)
    }

    /// How many events of this name the server goes through in one block until it has the last one of this moment.
    pub fn place_in_its_block(&self, name: &str, at: DateTime<Utc>) -> usize {
        let last_place = |block: &Block| {
            let named: Vec<_> = block.events.iter().filter(|event| event.name == name).collect();
            named.iter().rposition(|event| shown(event.at) == at).map(|place| place + 1)
        };
        self.files.values().flatten().filter_map(last_place).max().unwrap_or(0)
    }

    /// Those of the files that are gone.
    pub fn removed(&self, name: &str) -> Vec<&Happened> {
        self.removed.iter().filter(|event| event.name == name).collect()
    }

    fn takes(&mut self, time: Duration) -> bool {
        let is_in_time = time <= self.statement_limit;
        let took = time.min(self.statement_limit);
        self.clock += took;
        self.now += TimeDelta::from_std(took).unwrap();
        is_in_time
    }

    fn list_files(&mut self) -> ReadResult<Vec<NativeRow>> {
        let Some(newest) = self.files.keys().next_back().filter(|_| self.lists_its_files).cloned() else {
            return Ok(vec![unlisted(PATTERN)]);
        };
        if self.is_on_windows {
            // The statement asks for the first event of this file.
            if !self.takes(self.opening + self.returning) {
                return Err(ReadError::Stopped(CollectionStop::TimedOut));
            }
            self.lists(&newest);
            // Here it happens between the look into the file and the second list. That one has a new file, but not its size.
            self.go_on_meanwhile();
        }
        let newest = self.files.keys().next_back().unwrap().clone();
        let in_the_list = |path: &String| match self.is_on_windows {
            true => self.listed[path],
            false => (self.size(path), self.written[path]),
        };
        let row = |path: &String| {
            let (bytes, written) = in_the_list(path);
            // An older file was written earlier, so its number is negative.
            let later = Val::Int((written - in_the_list(&newest).1).num_seconds());
            replace(&file_row(path), &[("bytes", Val::Int(bytes)), ("written_later", later)])
        };
        let rows = self.files.keys().rev().map(row).collect();
        self.go_on_meanwhile();
        Ok(rows)
    }

    fn go_on_meanwhile(&mut self) {
        let Some(Meanwhile { begins_a_file, events }) = self.while_it_lists.take() else { return };
        if begins_a_file {
            self.begin_file();
        }
        self.write(events);
    }

    /// Whether the event is in this time, as the function sees it.
    fn has(&self, event: &Happened, from: DateTime<Utc>, until: DateTime<Utc>) -> bool {
        let ticks = |since: &str, at: DateTime<Utc>| {
            let since = at - self::at(since);
            i128::from(since.num_seconds()) * 10_000_000 + i128::from(since.subsec_nanos() / 100)
        };
        let of_event = ticks("1601-01-01T00:00:00Z", event.at);
        let of_value = |at| {
            let ticks = ticks("0001-01-01T00:00:00Z", at);
            ((ticks / 864_000_000_000) << 40) + ticks % 864_000_000_000
        };
        let has_no_effect = |value| value < at("1601-01-01T00:00:00Z");
        match self.finds {
            Finds::ByBits => of_value(from) <= of_event && of_event < of_value(until),
            Finds::ByTime => (has_no_effect(from) || from <= event.at) && (has_no_effect(until) || event.at < until),
            Finds::ByItsBeginning => has_no_effect(from) || from <= event.at,
            Finds::Everything => true,
            Finds::Nothing => false,
        }
    }

    fn events(
        &mut self,
        name: &'static str,
        in_window: bool,
        parameters: &[SqlParameter],
    ) -> ReadResult<Vec<NativeRow>> {
        let [
            SqlParameter::Integer(most),
            SqlParameter::Text(path),
            SqlParameter::Integer(after),
            SqlParameter::Integer(done),
            SqlParameter::Integer(largest),
            SqlParameter::Integer(room),
            window @ ..,
        ] = parameters
        else {
            panic!("{parameters:?}")
        };
        let window = match window {
            [SqlParameter::Text(from), SqlParameter::Text(until)] if in_window => Some((at(from), at(until))),
            [] if !in_window => None,
            _ => panic!("{parameters:?}"),
        };
        let after = (*after >= 0).then_some(*after);
        let question = format!("{name} {parameters:?}");
        let (most, done) = (*most as usize, *done as usize);
        let blocks: Vec<_> = match self.files.get(path) {
            Some(blocks) => blocks.iter().map(|block| (path, block)).collect(),
            None if path.contains('*') => {
                self.files.iter().flat_map(|(file, blocks)| blocks.iter().map(move |block| (file, block))).collect()
            }
            None => return Err(refused("The log file name is invalid (error 25718)")),
        };
        if after.is_some_and(|after| blocks.iter().all(|(_, block)| block.offset != after)) {
            let was_in_time = self.takes(self.opening);
            self.asked.push(Asked {
                name,
                question,
                path: path.clone(),
                after,
                in_window,
                most,
                done,
                returned: 0,
                was_in_time,
            });
            return Err(refused("The offset is invalid for the log file (error 25722)"));
        }
        let behind = blocks.into_iter().filter(|(_, block)| after.is_none_or(|after| block.offset > after));
        let events = behind.flat_map(|(file, block)| {
            block.events.iter().enumerate().map(move |(place, event)| (file, block.offset, place, event))
        });
        let matching = events
            .filter(|(.., event)| event.name == name)
            .filter(|(.., event)| window.is_none_or(|(from, until)| self.has(event, from, until)));
        let returned: Vec<_> = matching.take(done + most).collect();
        let mut sent = 0;
        let mut given = Vec::new();
        let rows = returned.iter().zip(1i64..).skip(done).map(|((file, offset, place, event), number)| {
            let bytes = |xml: &str| xml.encode_utf16().count() as i64 * 2;
            let is_whole = bytes(&event.xml) <= *largest;
            let xml = if is_whole { event.xml.clone() } else { event.xml.chars().take(8_000).collect() };
            sent += bytes(&xml);
            let own = [("file_name", Val::Text((*file).clone())), ("is_cut", Val::Int((!is_whole).into()))];
            let row = replace(&event_row(number, *offset, &utc(event.at), &xml), &own);
            if sent > *room {
                return replace(&row, &[("event_xml", Val::Null)]);
            }
            given.push((name, (*file).clone(), *offset, *place));
            row
        });
        let rows: Vec<_> = rows.collect();
        let returned = returned.len();
        let opened: Vec<_> = self.files.keys().filter(|file| path.contains('*') || *file == path).cloned().collect();
        opened.iter().for_each(|file| self.lists(file));
        let was_in_time = self.takes(self.opening + self.returning * returned as u32);
        self.asked.push(Asked {
            name,
            question,
            path: path.clone(),
            after,
            in_window,
            most,
            done,
            returned,
            was_in_time,
        });
        if !was_in_time {
            return Err(ReadError::Stopped(CollectionStop::TimedOut));
        }
        if rows.iter().map(NativeRow::value_bytes).sum::<usize>() > self.answer_limit {
            return Err(ReadError::Stopped(CollectionStop::ByteLimit));
        }
        self.given.extend(given);
        Ok(rows)
    }

    pub fn answer(&mut self, sql: &str, parameters: &[SqlParameter]) -> ReadResult<Vec<NativeRow>> {
        self.queries += 1;
        let observed_at = ("observed_at", Val::Text(utc(self.now)));
        if sql.contains("AS started_at_ticks") {
            return Ok(vec![instance::fixture::epoch(self.started_at)]);
        }
        if sql.contains("AS file_path_type") {
            if let Some(changed) = self.changed_configuration.clone().filter(|_| !self.asked.is_empty()) {
                return Ok(changed);
            }
            return Ok(vec![replace(&self.configuration, &[observed_at])]);
        }
        if sql == files_sql() {
            return self.refusal.map_or_else(|| self.list_files(), |refusal| Err(refusal()));
        }
        if sql == FIRST_EVENT {
            let first = self.files.values().flatten().flat_map(|block| &block.events).next().map(|event| event.at);
            let first = if self.has_the_first_file { first.map(|at| at - A_DAY) } else { first };
            return Ok(first.map(|at| NativeRow::of(&[("first_at", Val::Text(utc(at)))])).into_iter().collect());
        }
        for (name, in_window) in NAMES.iter().flat_map(|name| [(*name, false), (*name, true)]) {
            if sql == events_sql(name, in_window) {
                if self.fails.contains(&self.queries) {
                    return Err(refused("something else stopped it"));
                }
                return self.events(name, in_window, parameters);
            }
        }
        Ok(vec![replace(&self.identity, &[observed_at])])
    }
}

fn refused(words: &str) -> ReadError {
    ReadError::Source(Error::new(ErrorCode::QueryFailed, words))
}

/// SQL Server shows whole milliseconds, although the file has the time in ticks.
fn utc(at: DateTime<Utc>) -> String {
    shown(at).to_rfc3339_opts(SecondsFormat::Millis, true)
}

pub fn shown(at: DateTime<Utc>) -> DateTime<Utc> {
    at - TimeDelta::nanoseconds(i64::from(at.timestamp_subsec_nanos() % 1_000_000))
}

pub fn at(time: &str) -> DateTime<Utc> {
    parse_utc_instant(time).unwrap()
}

#[async_trait::async_trait]
impl SqlServerSession for FileServer {
    fn declared_use(&self) -> ReadUse {
        ReadUse::EVERYTHING
    }

    fn engine(&self) -> culprit_model::Engine {
        let roster = culprit_model::Roster::new([&culprit_mssql_portable::PROFILE], &[]).unwrap();
        roster.require(&crate::ID).unwrap()
    }

    async fn query(&mut self, sql: &str, parameters: Vec<SqlParameter>, limit: usize) -> ReadResult<Vec<NativeRow>> {
        let rows = self.answer(sql, &parameters)?;
        assert!(rows.len() <= limit, "the driver refuses more rows than it was told");
        self.sent += rows.iter().map(NativeRow::value_bytes).sum::<usize>();
        Ok(rows)
    }

    fn queries(&self) -> u32 {
        self.queries
    }

    fn now(&self) -> Instant {
        self.began + self.clock
    }

    async fn close(&mut self) -> SourceShutdown {
        SourceShutdown::Quiescent
    }
}
