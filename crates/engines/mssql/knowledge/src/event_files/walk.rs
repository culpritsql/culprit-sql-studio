//! Gets the events of one name out of the files of a session, the newest first, however many are in there.
//!
//! `sys.fn_xe_file_target_read_file` waits once for each event that it returns. Beside busy processors such a wait takes
//! about 12 ms, and opening a file takes as long as five of them. What the function leaves out by itself costs next to
//! nothing: it goes through 58 MB without an event of the name in 12 ms, or in 60 to 80 ms beside busy processors. So a
//! step asks for one name and for a few events, and it's the number of returned events that limits it. Nothing inside a
//! statement can end it in time. Each step is a statement of its own, and one that takes too long costs only itself.
//!
//! What is new comes behind the block of a file that the last read reached. If that is more than a read has time for, it
//! takes the events of the last minutes, and leaves those before them for later: when nothing newer is unread, the reads
//! go back in time, step by step.
use super::{FILES, Log, events_in_half, text_bytes, utc};
use crate::row::{NativeRow, integer, invalid_data, optional_integer, optional_signed_integer, optional_text, text};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use crate::sql_time::UtcPredicate;
use chrono::{DateTime, TimeDelta, Utc, serde::ts_milliseconds_option};
use culprit_model::{Error, ErrorCode, Result, coverage::UnreadLog, parse_utc_instant, time::canonical_time};
use culprit_protocol::CollectionStop;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    iter::successors,
    ops::Range,
    time::{Duration, Instant},
};

/// No step begins later than this after the first one. The second that a statement has is for a step that takes longer
/// than expected.
const READING: Duration = Duration::from_millis(700);
/// The last step is made so small that it probably ends before this.
const LAST_ANSWER: Duration = Duration::from_millis(900);
/// A step asks for as many events as it probably gets in this time.
const STEP: Duration = Duration::from_millis(300);
/// So many events, as long as nobody knows how long one takes.
pub(crate) const FIRST_STEP: usize = 5;
/// Opening a file takes as long as so many events.
const OPENING: usize = 5;
/// The first look for the newest events goes back so far. A collector comes every five minutes, so whatever happened since
/// its last read is in there.
const RECENTLY: TimeDelta = TimeDelta::minutes(10);
/// How much longer or shorter the next time is at most than the one before.
const LONGER: usize = 8;
const SHORTER: i32 = 64;
/// The file has the time of an event in ticks, but the function only shows whole milliseconds. So no time that it's asked
/// for is shorter, and each of them begins with a whole one.
pub(crate) const SHOWN: TimeDelta = TimeDelta::milliseconds(1);
/// Somebody can set the clock back. Then the last events of a file are so much later than the beginning of the next one.
const SET_BACK: TimeDelta = TimeDelta::minutes(1);
/// A server can keep 64 old files.
const MOST_FILES: usize = 65;
/// After so many tries without time for the next event, nobody gets it.
const MOST_TRIES: usize = 3;
/// So many times a read asks the files for events. It mostly ends earlier, by its time.
pub(crate) const MOST_STEPS: u32 = 24;
/// The last step of a read can take so many more, to learn how the server compares a time.
pub(crate) const BEHIND_THE_LAST_STEP: u32 = 4;

/// One file of the session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EventFile {
    path: String,
    /// When SQL Server began it at the latest, as its name says. For a server that didn't list its files, the first event of
    /// all of them says it.
    began: Option<DateTime<Utc>>,
    /// Its last block ends there.
    bytes: Option<i64>,
}

impl EventFile {
    fn of(path: String, bytes: Option<i64>) -> Self {
        // The name ends with the ticks since the year 1601.
        let ticks = path.rsplit_once('.').and_then(|(stem, _)| stem.rsplit_once('_')?.1.parse::<i64>().ok());
        let began = ticks.and_then(|ticks| NO_BEGINNING.checked_add_signed(TimeDelta::microseconds(ticks / 10)));
        Self { path, began, bytes }
    }

    /// The server didn't list its files, so this stands for all of them. Then no place says in which one it is.
    pub fn is_pattern(&self) -> bool {
        self.path.contains('*')
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    /// Every event of the files before this one happened before this time. The last one can have happened in the very
    /// millisecond in which SQL Server began this file, so that one doesn't count as read or as told.
    pub fn others_ended(&self) -> Option<DateTime<Utc>> {
        self.began.map(next_millisecond)
    }
}

/// The files of a session that a read can ask for events.
pub(crate) struct Files {
    /// The oldest first.
    pub all: Vec<EventFile>,
    /// So long after an event happened it can still come into a file.
    pub written_after: TimeDelta,
}

/// The files of the session, the newest first. Their names are in the order of time, unless somebody set the clock back.
pub(crate) fn files_sql() -> String {
    format!(
        "DECLARE /* culprit */ {FILES}
DECLARE @newest datetime2=(SELECT written FROM @files WHERE path=(SELECT MAX(path) FROM @files));
SELECT TOP (@P1) path,bytes,DATEDIFF_BIG(second,@newest,written) AS written_later FROM @files ORDER BY path DESC OPTION(MAXDOP 1);"
    )
}

/// The files that count, the oldest first.
pub(crate) async fn files<R: SqlServerSession>(io: &mut R, Log { pattern, written_after }: &Log) -> Result<Files> {
    let (folder, name) = super::folder_and_name(pattern);
    let parameters = vec![
        SqlParameter::Integer(MOST_FILES as i64),
        SqlParameter::Text(folder.into()),
        SqlParameter::Text(name.into()),
    ];
    let rows = io.query(&files_sql(), parameters, MOST_FILES).await.map_err(ReadError::into_error)?;
    let mut files = rows
        .iter()
        .map(|row| {
            let file = EventFile::of(text(row, "path")?, optional_integer(row, "bytes")?);
            Ok((file, optional_signed_integer(row, "written_later")?.unwrap_or(0)))
        })
        .collect::<Result<Vec<_>>>()?;
    // After somebody set the clock back, only the file that was written last is sure to be the newest one.
    let last = files.iter().map(|(_, later)| *later).max().ok_or_else(invalid_data)?;
    if last > 300 {
        files.retain(|(_, later)| *later == last);
    }
    files.reverse();
    if let Some((all, _)) = files.iter_mut().find(|(file, _)| file.is_pattern()) {
        let first = io.query(FIRST_EVENT, vec![SqlParameter::Text(all.path.clone())], 1).await;
        let first = first.map_err(ReadError::into_error)?;
        let first_at = first.first().map(|row| instant(&text(row, "first_at")?)).transpose()?;
        // That event can have waited until it was written, and meanwhile later ones came into the file before.
        all.began = first_at.map(|at| at + *written_after);
    }
    Ok(Files { all: files.into_iter().map(|(file, _)| file).collect(), written_after: *written_after })
}

/// When the first event of the files happened, for a server that didn't list them. Their names say it otherwise.
pub(crate) const FIRST_EVENT: &str =
    "SELECT TOP (1) /* culprit */ CONVERT(varchar(40),timestamp_utc,127)+'Z' AS first_at
 FROM sys.fn_xe_file_target_read_file(@P1,NULL,NULL,NULL) OPTION(MAXDOP 1)";

/// The next events of one name. SQL Server decodes every event of a file for a list of names, but only the matching ones
/// for a single name. The same goes for two times that it compares inside of the function.
///
/// Nothing in it sorts, so it needs no query memory: the events come in the order of the file. Each text takes its share of
/// the answer in that order, and from the first one without room on, all of them wait for the next step. Of an event that
/// is too large it sends the beginning, which says what failed and when, and that it is cut. The collation keeps that from
/// ending within a character, because the driver refuses a whole answer with half a character in it.
pub(crate) fn events_sql(name: &str, in_window: bool) -> String {
    let (times, within) = if in_window {
        (
            "DECLARE /* culprit */ @from datetime2(7)=CONVERT(datetime2(7),@P7,127),@until datetime2(7)=CONVERT(datetime2(7),@P8,127);\n",
            " AND timestamp_utc>=@from AND timestamp_utc<@until",
        )
    } else {
        ("", "")
    };
    format!(
        r"{times}SELECT /* culprit */ l.number,l.file_name,l.file_offset,CONVERT(varchar(40),l.at,127)+'Z' AS timestamp_utc,l.is_cut,
 CASE WHEN SUM(ISNULL(DATALENGTH(l.event_xml),0)) OVER(ORDER BY (SELECT NULL) ROWS UNBOUNDED PRECEDING)<=@P6 THEN l.event_xml END AS event_xml
FROM (SELECT TOP (@P1) number,file_name,file_offset,at,CASE WHEN DATALENGTH(event_data)<=@P5 THEN 0 ELSE 1 END AS is_cut,
  CASE WHEN DATALENGTH(event_data)<=@P5 THEN event_data ELSE LEFT(event_data COLLATE Latin1_General_100_CI_AS_SC,8000) END AS event_xml
 FROM (SELECT ROW_NUMBER() OVER(ORDER BY (SELECT NULL)) AS number,file_name,file_offset,timestamp_utc AS at,event_data
  FROM sys.fn_xe_file_target_read_file(@P2,NULL,CASE WHEN @P3>=0 THEN @P2 END,CASE WHEN @P3>=0 THEN @P3 END)
  WHERE object_name=N'{name}'{within}) named WHERE number>@P4) l OPTION(MAXDOP 1)"
    )
}

/// How the function compares the time of an event with a value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Compares {
    #[default]
    Unknown,
    /// It compares the 64 bits of both, but they don't mean the same. An event has the number of ticks since the year 1601.
    /// A value has its days since the year 1 in the upper three bytes and the ticks of the day in the lower five.
    Bits,
    /// As it should, like SQL Server 2025. A value before the year 1601 has no effect there.
    Right,
    /// In no way that Culprit knows. Then only the place in the file says what is new.
    Wrong,
}

impl Compares {
    /// The lower five bytes have room for more ticks than a day has. So for 6.5 of 30.5 hours no value has the bits of an
    /// event.
    const LOWER_BITS: u32 = 40;
    const TICKS_OF_A_DAY: i64 = 864_000_000_000;

    fn is_usable(self) -> bool {
        matches!(self, Self::Bits | Self::Right)
    }

    /// The nearest whole millisecond that a value can say, not later than this time or not earlier.
    pub fn border(self, at: DateTime<Utc>, earlier: bool) -> DateTime<Utc> {
        let whole = |ticks: i64| if earlier { ticks / MILLISECOND } else { (ticks - 1).div_euclid(MILLISECOND) + 1 };
        let ticks = whole(ticks_of(at)) * MILLISECOND;
        let days = ticks >> Self::LOWER_BITS << Self::LOWER_BITS;
        if self != Self::Bits || ticks - days < Self::TICKS_OF_A_DAY {
            time_of(ticks)
        } else if earlier {
            time_of(whole(days + Self::TICKS_OF_A_DAY - 1) * MILLISECOND)
        } else {
            time_of(whole(days + (1 << Self::LOWER_BITS)) * MILLISECOND)
        }
    }

    /// Whether a value can say this time, to the millisecond.
    pub fn has_a_value(self, at: DateTime<Utc>) -> bool {
        self.is_usable() && self.border(at, true) == Self::Right.border(at, true)
    }

    /// `at` has to be a time that a value can say.
    fn parameter(self, at: DateTime<Utc>) -> Result<SqlParameter> {
        const YEAR_ONE: i64 = 584_388;
        let value = if self == Self::Bits {
            let ticks = ticks_of(at);
            let (days, of_the_day) = (ticks >> Self::LOWER_BITS, ticks & ((1 << Self::LOWER_BITS) - 1));
            time_of((days - YEAR_ONE) * Self::TICKS_OF_A_DAY + of_the_day)
        } else {
            at
        };
        UtcPredicate::AtOrAfter.parameter(value)
    }
}

const MILLISECOND: i64 = 10_000;

/// The ticks since the year 1601. One of them is 100 ns.
fn ticks_of(at: DateTime<Utc>) -> i64 {
    let since = at - NO_BEGINNING;
    since.num_seconds() * 10_000_000 + i64::from(since.subsec_nanos()) / 100
}

/// The millisecond behind the one of this time. Events of the same one can be older or newer.
fn next_millisecond(at: DateTime<Utc>) -> DateTime<Utc> {
    Compares::Right.border(at, true) + SHOWN
}

fn time_of(ticks: i64) -> DateTime<Utc> {
    let (seconds, rest) = (ticks.div_euclid(10_000_000), ticks.rem_euclid(10_000_000));
    NO_BEGINNING + TimeDelta::seconds(seconds) + TimeDelta::nanoseconds(rest * 100)
}

/// One event in its file.
#[derive(Clone, Debug)]
pub(crate) struct Event {
    /// The file that was asked, or the pattern.
    pub path: String,
    /// The file that it is in.
    pub file: String,
    pub offset: i64,
    pub at: DateTime<Utc>,
    pub xml: String,
    /// It was too large, so this is only its beginning.
    pub is_cut: bool,
}

/// What one answer had room for.
struct Answer {
    events: Vec<Event>,
    /// There is an event, but not enough room for it.
    has_no_room: bool,
    /// Nothing else is behind these events.
    is_whole: bool,
    /// Each of them happened in the time that was asked for.
    is_of_the_time: bool,
}

/// The events of a time behind a block of a file, and how many of them were read. They come in the order of the file.
///
/// All of its times are whole milliseconds, also when a collector keeps it until its next read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stretch {
    path: String,
    /// SQL Server only goes on behind a whole block, so this is the last one whose events were all read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    behind: Option<i64>,
    #[serde(default, with = "ts_milliseconds_option", skip_serializing_if = "Option::is_none")]
    from: Option<DateTime<Utc>>,
    #[serde(default, with = "ts_milliseconds_option", skip_serializing_if = "Option::is_none")]
    until: Option<DateTime<Utc>>,
    /// The blocks whose events belong to it. The function can return others, from those behind `behind` on.
    blocks: Range<i64>,
    /// Every event in these blocks happened from the first of these times on and before the second one, as far as somebody
    /// knows.
    #[serde(default, with = "ts_milliseconds_option", skip_serializing_if = "Option::is_none")]
    since: Option<DateTime<Utc>>,
    #[serde(default, with = "ts_milliseconds_option", skip_serializing_if = "Option::is_none")]
    before: Option<DateTime<Utc>>,
    /// So many events behind that block were read, and `last` is the block that they are in.
    #[serde(default, skip_serializing_if = "is_zero")]
    done: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last: Option<i64>,
    /// The latest time of an event that was read.
    #[serde(default, with = "ts_milliseconds_option", skip_serializing_if = "Option::is_none")]
    latest: Option<DateTime<Utc>>,
    /// When the last one in the file happened. SQL Server writes some events late, so one in front of it can be later.
    #[serde(default, with = "ts_milliseconds_option", skip_serializing_if = "Option::is_none")]
    reached: Option<DateTime<Utc>>,
    /// Since when many of them came at once, and how many nanoseconds the last ones were apart.
    #[serde(default, with = "ts_milliseconds_option", skip_serializing_if = "Option::is_none")]
    came_since: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    apart: Option<i64>,
    /// How often there was no time for the next event. A read without the names of the files counts as one, too, if it only
    /// had time for a part.
    #[serde(default, skip_serializing_if = "is_zero")]
    failed: usize,
}

fn is_zero(number: &usize) -> bool {
    *number == 0
}

impl Stretch {
    fn of(file: &EventFile) -> Self {
        Self {
            path: file.path.clone(),
            behind: None,
            from: None,
            until: None,
            blocks: 0..i64::MAX,
            since: None,
            before: None,
            done: 0,
            last: None,
            latest: None,
            reached: None,
            came_since: None,
            apart: None,
            failed: 0,
        }
    }

    /// The time that the server has to compare, unless it's the whole file.
    fn window(&self) -> Option<Window> {
        (self.from.is_some() || self.until.is_some())
            .then(|| Window { from: self.from.unwrap_or(NO_BEGINNING), until: self.until.unwrap_or(NO_END) })
    }

    /// These events came next.
    fn go_behind(&mut self, events: &[Event]) {
        let Some(last) = events.last().map(|event| event.offset) else { return };
        let blocks = events.iter().map(|event| event.offset).chain(self.last);
        // A pattern stands for several files, and then no block says in which one it is.
        match blocks.filter(|offset| *offset < last).max().filter(|_| !self.path.contains('*')) {
            Some(before) => {
                self.behind = Some(before);
                self.done = events.iter().filter(|event| event.offset == last).count();
            }
            None => self.done += events.len(),
        }
        // A flood can begin after quiet minutes, so the first half of them doesn't count. One event alone says nothing, but
        // the time since the one before it does.
        let half = &events[(events.len() - 1) / 2..];
        let since = if half.len() > 1 { half.iter().map(|event| event.at).min() } else { self.reached };
        // If it begins behind others of the same flood, that one is as old as they are.
        let is_split_from_others = self.latest.is_none() && self.came_since.is_some();
        self.latest = events.iter().map(|event| event.at).chain(self.latest).max();
        self.reached = events.last().map(|event| event.at);
        let nanoseconds = |since: DateTime<Utc>| (self.reached? - since).abs().num_nanoseconds();
        self.apart = since.and_then(nanoseconds).map(|during| during / (half.len() as i64 - 1).max(1));
        self.came_since = if is_split_from_others { self.came_since } else { since };
        // Somebody can have set the clock back since.
        self.before = self.before.max(self.latest.filter(|_| self.before.is_some()).map(|latest| latest + SHOWN));
        self.last = Some(last);
        if !self.path.contains('*') {
            self.failed = 0;
        }
    }

    /// Everything of it was read, and the file ended at `end` before that. So the next events are in blocks from there on.
    /// The server only goes on behind a block that is there, so it returns some events once more. Another name can have
    /// shown a later one than this name has. If that isn't the last one with an event of this name either, because older
    /// ones wait, `written_since` keeps the server from returning those.
    fn go_to_the_end(
        &mut self,
        end: i64,
        known: Option<i64>,
        since: DateTime<Utc>,
        written_since: Option<DateTime<Utc>>,
    ) {
        *self = Self { from: written_since, since: Some(since), ..self.behind_the_end(end, known) };
    }

    fn behind_the_end(&self, end: i64, known: Option<i64>) -> Self {
        let behind = [self.behind, self.last, known].into_iter().flatten().filter(|block| *block < end).max();
        Self { behind, blocks: end..i64::MAX, ..self.begun_again() }
    }

    /// Whether a statement for as many events would be the same for both.
    fn asks_like(&self, other: &Self) -> bool {
        let question = |it: &Self| (it.behind, it.done, it.window(), it.blocks.end);
        self.path == other.path && question(self) == question(other)
    }

    fn begun_again(&self) -> Self {
        Self {
            done: 0,
            last: None,
            latest: None,
            reached: None,
            came_since: None,
            apart: None,
            failed: 0,
            ..self.clone()
        }
    }

    /// Leaves everything before this time to the other one, which it returns.
    fn split(&mut self, at: DateTime<Utc>) -> Self {
        // The events come in the order of the file. If all that were read are before this time, the older ones go on
        // behind them. Otherwise nobody knows how many of them each part has, and both begin again.
        let goes_on = self.latest.is_none_or(|latest| latest < at);
        let older = Self { until: Some(at), failed: 0, ..if goes_on { self.clone() } else { self.begun_again() } };
        *self = Self { from: Some(at), came_since: self.came_since.filter(|_| goes_on), ..self.begun_again() };
        older
    }

    /// How many events there are in this time, if they go on as the last ones that were read.
    fn events_in(&self, time: TimeDelta) -> Option<f64> {
        let during = time.num_nanoseconds().map_or(f64::MAX, |nanos| nanos as f64);
        self.apart.map(|apart| if apart > 0 { during / apart as f64 } else { f64::INFINITY })
    }

    /// Many events came at once, and at the end of this time there is none. The last one of them is probably about as far
    /// away as the first one, and not near the end. So this goes from hours to milliseconds in a few steps, and then it
    /// takes the half each time.
    fn middle_of(&self, left: TimeDelta) -> Option<TimeDelta> {
        let close = (self.reached? - self.came_since?).max(SHOWN);
        let between = (left.as_seconds_f64() * close.as_seconds_f64()).sqrt() * 1e9;
        Some(if close < left / 4 { TimeDelta::nanoseconds(between as i64) } else { left / 2 })
    }

    /// Whether it only looks if a flood goes on for so long.
    fn is_a_try(&self) -> bool {
        self.done == 0 && self.came_since.is_some()
    }

    /// The same for everything up to this block. The first event behind it happened at this time. SQL Server writes an event
    /// a while after it happened, so an older block can have a later one.
    fn split_behind(&mut self, block: i64, at: DateTime<Utc>, written_after: TimeDelta) -> Self {
        let next = (block + 1).clamp(self.blocks.start, self.blocks.end);
        let since = self.since.max(Some(at - written_after));
        let newer = Self { behind: Some(block), blocks: next..self.blocks.end, since, ..self.begun_again() };
        let older = std::mem::replace(self, newer);
        Self { blocks: older.blocks.start..next, before: Some(at + written_after), ..older }
    }

    /// Without the events before this time. That says nothing about how many events a step has to skip, so it only goes for
    /// one that begins.
    fn only_since(&mut self, from: DateTime<Utc>) {
        if self.done == 0 && self.until.is_none_or(|until| from < until) {
            self.from = self.from.max(Some(from));
        }
    }

    /// No unread event of it is older, as far as somebody knows.
    fn begins(&self, written_after: TimeDelta) -> Option<DateTime<Utc>> {
        let behind = self.latest.map(|latest| latest - written_after);
        self.from.max(self.since).max(behind)
    }

    /// Whether it can ask for an event of this time, read or not.
    fn can_have(&self, at: DateTime<Utc>, written_after: TimeDelta) -> bool {
        self.window().is_none_or(|window| window.has(at))
            && self.since.is_none_or(|since| since - written_after <= at)
            && self.before.is_none_or(|before| at < before + written_after)
    }

    /// Whether an event is one of those that it asks for, read or not.
    fn has(&self, path: &str, offset: i64, at: DateTime<Utc>) -> bool {
        self.path == path
            && self.blocks.contains(&offset)
            && self.behind.is_none_or(|behind| offset > behind)
            && self.window().is_none_or(|window| window.has(at))
    }
}

/// What the steps of one read share.
pub(crate) struct Steps<'a, R> {
    io: &'a mut R,
    limits: Limits,
    began: Instant,
    learned: &'a mut Learned,
    /// Whether the pace is from this read.
    is_measured: bool,
    /// When this read came to the older events.
    came_to_older: Option<Duration>,
    /// What the answers had so far.
    bytes: usize,
    texts: Texts,
    /// What the server said when the read tested how it compares a time. A step can have the same question.
    tested: Vec<(Stretch, Answer)>,
}

/// How large the events of a read were so far.
#[derive(Clone, Copy, Debug, Default)]
struct Texts {
    events: usize,
    bytes: usize,
}

/// What the reads found out about the server.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Learned {
    pub compares: Compares,
    pace: Option<Pace>,
    /// The last block of each file that an answer showed. It only helps a name that has older events than another one.
    #[serde(skip)]
    ends: BTreeMap<String, i64>,
}

impl Learned {
    /// The files can be others now. How the server compares a time stays the same until it starts again.
    pub fn forget_the_files(&mut self) {
        self.ends.clear();
    }
}

/// What a question costs.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pace {
    opening: Duration,
    /// For each returned event.
    event: Duration,
}

impl Pace {
    /// One answer doesn't say how much of its time was for the opening, but an earlier one without events does.
    fn of(took: Duration, returned: usize, before: Option<Self>) -> Self {
        let share = |parts: usize| took / u32::try_from(parts).unwrap_or(u32::MAX);
        if returned == 0 {
            // If the server became slower since then, its events take longer, too.
            let event = before.filter(|before| took < 2 * before.opening).map(|before| before.event);
            let slower = before.map_or(share(OPENING), |before| before.event.max(share(OPENING)));
            return Self { opening: took, event: event.unwrap_or(slower) };
        }
        let usual = share(OPENING + returned) * OPENING as u32;
        let opening = before.map(|before| before.opening).filter(|opening| *opening < took).unwrap_or(usual);
        Self { opening, event: (took - opening) / u32::try_from(returned).unwrap_or(u32::MAX) }
    }
}

/// One read has room for so many full answers at least. The first one can be a look behind a block, which has no news yet.
pub(super) const LEAST_ANSWERS: u32 = 2;

/// What one read may ask for.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    steps: u32,
    /// Nobody wants to see more events.
    events: usize,
    answer_bytes: u32,
    all_answers_bytes: u32,
    largest: i64,
}

impl Limits {
    /// The driver takes so many bytes in one answer, and so many in all answers together. A collector allows as much for one
    /// answer as some reads have for all of them. Then the first answer would already end the read, however small it is.
    pub fn new(steps: u32, events: usize, answer_bytes: u32, all_answers_bytes: u32) -> Self {
        let answer_bytes = answer_bytes.min(all_answers_bytes / LEAST_ANSWERS);
        Self { steps, events, answer_bytes, all_answers_bytes, largest: all_answers_bytes.into() }
    }

    /// Of a larger event only its beginning comes.
    pub fn with_largest(self, largest: i64) -> Self {
        Self { largest, ..self }
    }

    /// So many steps it can take, however much each answer brings.
    #[cfg(test)]
    pub fn least_steps(&self) -> u32 {
        self.steps.min(self.all_answers_bytes / self.answer_bytes)
    }

    #[cfg(test)]
    pub fn answer_bytes(&self) -> usize {
        self.answer_bytes as usize
    }
}

impl<'a, R: SqlServerSession> Steps<'a, R> {
    pub fn new(io: &'a mut R, limits: Limits, learned: &'a mut Learned) -> Self {
        let began = io.now();
        let (texts, tested) = Default::default();
        Self { io, limits, began, learned, is_measured: false, came_to_older: None, bytes: 0, texts, tested }
    }

    /// The same read goes on, with as much time and room as it had at first. It still knows how long an event takes, and how
    /// large one is.
    pub fn next_round(&mut self, limits: Limits) {
        (self.limits, self.began, self.came_to_older, self.bytes) = (limits, self.io.now(), None, 0);
        self.tested.clear();
    }

    fn elapsed(&self) -> Duration {
        self.io.now().saturating_duration_since(self.began)
    }

    pub fn compares(&self) -> Compares {
        self.learned.compares
    }

    /// Something can be wrong with the places, so the read begins again without them.
    pub fn forget_the_files(&mut self) {
        self.learned.forget_the_files();
    }

    /// From now on nobody wants to see more events than this.
    pub fn wants(&mut self, events: usize) {
        self.limits.events = events.max(1);
    }

    pub fn is_over(&self) -> bool {
        // One answer alone always has room, see `Limits::new`.
        let next_answer = self.bytes.saturating_add(self.limits.answer_bytes as usize);
        self.limits.steps == 0 || self.elapsed() >= READING || next_answer > self.limits.all_answers_bytes as usize
    }

    /// How many events the next step has time for, if the function has to return so many others in front of them. Several
    /// names can wait for their newest events, and each of them gets its share of the time.
    fn in_time(&self, done: usize, names: usize) -> usize {
        let left = LAST_ANSWER.saturating_sub(self.elapsed());
        // Behind the same block, each further step costs more than the one before. So this one takes what it can.
        let time = if done == 0 { STEP.min(left / names.max(1) as u32) } else { left };
        let expected = self.events_in(time, done).unwrap_or(FIRST_STEP);
        // On a server that needs long to open a file, a step for one event would mostly pay for that.
        let worth_it = self.events_in(left, done).unwrap_or(FIRST_STEP).min(OPENING);
        // The server can have become slower since the last read.
        let most = if self.is_measured { usize::MAX } else { FIRST_STEP.max(done) };
        expected.max(worth_it).min(most)
    }

    /// How many events one answer has room for. Half of it is for the texts.
    fn in_an_answer(&self) -> usize {
        self.limits.events.min(events_in_half(self.limits.answer_bytes)).max(1)
    }

    /// So many events a time should have that a later step asks for. A step with room for a few more sees that these are
    /// all of them. Otherwise it takes another one, which costs as much again.
    fn expected(&self) -> usize {
        let usual = self.events_in(STEP, 0).unwrap_or(FIRST_STEP);
        let worth_it = self.events_in(LAST_ANSWER, 0).unwrap_or(FIRST_STEP).min(OPENING);
        let with_room = (self.text_of_an_answer() / self.bytes_of(1.0)) as usize;
        (usual.max(worth_it).min(self.limits.events).min(with_room) * 3 / 4).max(1)
    }

    /// The time that a whole read has. Before the older events, it asks for the newest ones of each name.
    fn of_a_read(&mut self, is_newest: bool) -> Duration {
        let elapsed = self.elapsed();
        LAST_ANSWER.saturating_sub(if is_newest { Duration::ZERO } else { *self.came_to_older.get_or_insert(elapsed) })
    }

    /// How many events more it probably gets in this time. `None` as long as nobody knows how long one takes.
    fn events_in(&self, time: Duration, done: usize) -> Option<usize> {
        let Pace { opening, event } = self.learned.pace?;
        let events = time.saturating_sub(opening).as_nanos() / event.as_nanos().max(1);
        Some(usize::try_from(events).unwrap_or(usize::MAX).saturating_sub(done))
    }

    /// Whether so many events more take no longer than this and have no more bytes, and somebody wants to see them.
    fn fits(&self, events: f64, done: usize, (time, bytes): (Duration, f64)) -> bool {
        let Some(pace) = self.learned.pace else { return false };
        let takes = pace.opening.as_secs_f64() + pace.event.as_secs_f64() * (events + done as f64);
        events <= 2.0 * self.limits.events as f64 && takes <= time.as_secs_f64() && self.bytes_of(events) <= bytes
    }

    /// How many bytes so many events have, if they are as large as those of this read. As long as it has seen none, each of
    /// them can be the largest that an answer has room for.
    fn bytes_of(&self, events: f64) -> f64 {
        let largest = self.limits.largest.min(text_bytes(self.limits.answer_bytes, 1).into());
        let Texts { events: seen, bytes } = self.texts;
        events * if seen > 0 { bytes as f64 / seen as f64 } else { largest as f64 }
    }

    /// The texts of one answer have at least so many bytes. SQL Server counts two for each character, and most have one.
    fn text_of_an_answer(&self) -> f64 {
        f64::from(text_bytes(self.limits.answer_bytes, 1) / 2)
    }

    /// A step can begin until a read has so many bytes. Before that it got `bytes`.
    fn bytes_left(&self, bytes: usize) -> f64 {
        f64::from(self.limits.all_answers_bytes - self.limits.answer_bytes) - bytes as f64
    }

    /// The next events of a stretch. `None` if the time of the statement was over.
    async fn ask(&mut self, name: &str, stretch: &Stretch, compares: Compares, most: usize) -> Result<Option<Answer>> {
        let is_it = |(tested, _): &(Stretch, Answer)| most == 1 && tested.asks_like(stretch);
        if let Some(tested) = self.tested.iter().position(is_it) {
            return Ok(Some(self.tested.swap_remove(tested).1));
        }
        let answer = self.ask_once(name, stretch, compares, most).await?;
        if most > 1 && answer.as_ref().is_some_and(|answer| answer.has_no_room) {
            // Each event takes some room beside its text. One that is alone has the most.
            return self.ask_once(name, stretch, compares, 1).await;
        }
        Ok(answer)
    }

    async fn ask_once(
        &mut self,
        name: &str,
        stretch: &Stretch,
        compares: Compares,
        most: usize,
    ) -> Result<Option<Answer>> {
        let window = stretch.window();
        let room = text_bytes(self.limits.answer_bytes, most);
        let mut parameters = vec![
            SqlParameter::Integer(most as i64),
            SqlParameter::Text(stretch.path.clone()),
            SqlParameter::Integer(stretch.behind.unwrap_or(-1)),
            SqlParameter::Integer(stretch.done as i64),
            SqlParameter::Integer(self.limits.largest.min(text_bytes(self.limits.answer_bytes, 1).into())),
            SqlParameter::Integer(room.into()),
        ];
        if let Some(window) = window {
            parameters.extend([compares.parameter(window.from)?, compares.parameter(window.until)?]);
        }
        self.limits.steps = self.limits.steps.saturating_sub(1);
        let began = self.io.now();
        let answer = self.io.query(&events_sql(name, window.is_some()), parameters, most).await;
        let took = self.io.now().saturating_duration_since(began);
        self.is_measured = true;
        let rows = match answer.map_err(ReadError::into_error) {
            Ok(rows) => rows,
            Err(error) if CollectionStop::from_error(&error) == CollectionStop::TimedOut => {
                self.learned.pace = Some(Pace::of(took, stretch.done + 1, self.learned.pace));
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let bytes = rows.iter().map(NativeRow::value_bytes).sum::<usize>();
        (self.bytes, self.texts.bytes) = (self.bytes + bytes, self.texts.bytes + bytes);
        self.learned.pace = Some(Pace::of(took, stretch.done + rows.len(), self.learned.pace));
        let mut events = Vec::new();
        for (row, number) in rows.iter().zip(stretch.done as i64 + 1..) {
            if integer(row, "number")? != number {
                return Err(invalid_data());
            }
            let Some(xml) = optional_text(row, "event_xml")? else { break };
            events.push(Event::decode(row, &stretch.path, xml)?);
        }
        self.texts.events += events.len();
        let has_no_room = events.is_empty() && !rows.is_empty();
        if has_no_room && most == 1 {
            return Err(CollectionStop::ByteLimit.error());
        }
        if let Some(last) = events.last() {
            let end = self.learned.ends.entry(stretch.path.clone()).or_insert(last.offset);
            *end = last.offset.max(*end);
        }
        let before_its_end = events.iter().take_while(|event| event.offset < stretch.blocks.end).count();
        let is_whole = before_its_end < events.len() || rows.len() < most && events.len() == rows.len();
        events.truncate(before_its_end);
        Ok(Some(Answer {
            has_no_room,
            is_whole,
            is_of_the_time: window.is_none_or(|window| events.iter().all(|event| window.has(event.at))),
            events,
        }))
    }

    /// Whether the server finds events by their time. An update can change how it does that, so it's asked with an event
    /// that is known to be there. The value for this event has to find it: a server that compares in another way would look
    /// like one without news. The next value must not find it, because SQL Server 2025 finds everything with a value that it
    /// doesn't understand. That can be all events of a file, so each question is for one of them.
    async fn can_compare(&mut self, name: &str, asked: &Stretch, found: &[Event]) -> Result<bool> {
        let compares = self.learned.compares;
        let Some(known) = found.first().filter(|_| compares == Compares::Unknown) else {
            return Ok(compares.is_usable());
        };
        for way in [Compares::Bits, Compares::Right] {
            let (from, next) = (way.border(known.at, true), way.border(known.at + SHOWN, false));
            let known = Stretch { from: Some(from), until: Some(next), ..asked.begun_again() };
            let later = Stretch { from: Some(next), until: None, ..known.clone() };
            let Some(it) = self.ask(name, &known, way, 1).await? else { return Ok(false) };
            if it.events.is_empty() || !it.is_of_the_time {
                continue;
            }
            let Some(others) = self.ask(name, &later, way, 1).await? else { return Ok(false) };
            if others.is_of_the_time {
                self.tested = vec![(known, it), (later, others)];
                self.learned.compares = way;
                return Ok(true);
            }
        }
        self.learned.compares = Compares::Wrong;
        Ok(false)
    }

    /// The first event of the stretch that comes behind this block. `None` if the server refuses the place because no block
    /// begins there, or if it has nothing newer than this time.
    async fn first_behind(
        &mut self,
        name: &str,
        stretch: &Stretch,
        block: i64,
        since: DateTime<Utc>,
    ) -> Result<Option<Event>> {
        let behind = Stretch { behind: Some(block), ..stretch.begun_again() };
        match self.ask(name, &behind, self.learned.compares, 1).await {
            Ok(answer) => {
                let first = answer.filter(|answer| answer.is_of_the_time);
                let first = first.and_then(|answer| answer.events.into_iter().next());
                Ok(first.filter(|event| event.offset > block && event.at >= since))
            }
            Err(error) if error.code == ErrorCode::QueryFailed && is_from_the_source(&error) => Ok(None),
            Err(error) => Err(error),
        }
    }
}

/// Whether SQL Server itself refused the statement, and it wasn't stopped by a limit of Culprit.
fn is_from_the_source(error: &Error) -> bool {
    CollectionStop::from_error(error) == CollectionStop::SourceUnavailable
}

impl Event {
    fn decode(row: &NativeRow, path: &str, xml: String) -> Result<Self> {
        let at = instant(&text(row, "timestamp_utc")?)?;
        let offset = integer(row, "file_offset")?;
        if offset < 0 {
            return Err(invalid_data());
        }
        let is_cut = integer(row, "is_cut")? != 0;
        Ok(Self { path: path.to_owned(), file: text(row, "file_name")?, offset, at, xml, is_cut })
    }
}

fn instant(at: &str) -> Result<DateTime<Utc>> {
    parse_utc_instant(&canonical_time(at)?).map_err(|_| invalid_data())
}

/// SQL Server counts the time of an event from the year 1601. No event is older.
const NO_BEGINNING: DateTime<Utc> = DateTime::from_timestamp(-11_644_473_600, 0).unwrap();
/// The last day that it knows.
const NO_END: DateTime<Utc> = DateTime::from_timestamp(253_402_214_400, 0).unwrap();

/// The events from one time on and before another one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Window {
    from: DateTime<Utc>,
    until: DateTime<Utc>,
}

impl Window {
    fn has(&self, at: DateTime<Utc>) -> bool {
        self.from <= at && at < self.until
    }
}

/// How fast the events of an answer followed each other that wasn't the last one.
struct Rate {
    events: usize,
    during: TimeDelta,
    /// From the last of them until the end of the time that was asked for.
    left: TimeDelta,
}

impl Rate {
    /// A flood can begin after quiet minutes, and then all of these events together look slow. So the last half of them
    /// counts, if those came faster.
    fn of(events: &[Event], ends: DateTime<Utc>) -> Self {
        let (all, last) = (Self::of_all(events, ends), Self::of_all(&events[events.len() / 2..], ends));
        if last.rest() > all.rest() { last } else { all }
    }

    fn of_all(events: &[Event], ends: DateTime<Utc>) -> Self {
        let times = || events.iter().map(|event| event.at);
        // One that SQL Server wrote late says nothing about how far the others are.
        let (first, last) = (times().min().unwrap_or(ends), times().next_back().unwrap_or(ends));
        Self { events: events.len(), during: last - first, left: ends - last }
    }

    /// How many more there probably are.
    fn rest(&self) -> f64 {
        let seconds = |time: TimeDelta| time.num_nanoseconds().map_or(f64::MAX, |nanos| nanos as f64);
        match seconds(self.left) {
            // One event says nothing about how fast they follow each other.
            left if left <= 0.0 || self.events < 2 => 0.0,
            left => self.events as f64 * left / seconds(self.during),
        }
    }

    /// The last part of the time that is left, with probably so many events.
    fn window_with(&self, events: usize) -> TimeDelta {
        if self.during <= TimeDelta::zero() {
            // They all happened at once. That says nothing about the time after it, and as many can come in all of that.
            return self.left / 4;
        }
        let events = i32::try_from(events).unwrap_or(i32::MAX);
        let expected = self.during.checked_mul(events).map_or(self.left, |time| time / self.events as i32);
        expected.min(self.left / 2).max(self.left / SHORTER)
    }
}

/// Where the reads of one name are in the files. Each read hands it on to the next one.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Walk {
    /// The newest events that nobody has read. Everything in front of it was read, or is in `older`.
    newest: Option<Stretch>,
    /// What had to wait because there was only time for newer events.
    older: Vec<Stretch>,
    /// When a read last had all of the newest events.
    ended_at: Option<DateTime<Utc>>,
    /// The time that the next stretch has at most, as soon as there was one with too many events.
    window: Option<TimeDelta>,
    /// Nothing happened right after the newest one that waits.
    is_quiet: bool,
    /// The last read that asked for the newest events didn't get all of them.
    is_behind: bool,
    /// Older events than this were left out for good.
    left_out_before: Option<DateTime<Utc>>,
    /// Where the files began that a server didn't list.
    unlisted_since: Option<DateTime<Utc>>,
    /// When its last step was, counted over all names. The one that waited longest is the next one.
    turn: u64,
    /// The last read looked behind the block that it was in, and then it had no time for the rest of that block.
    only_looked: bool,
}

impl Default for Walk {
    fn default() -> Self {
        Self {
            newest: None,
            older: Vec::new(),
            ended_at: None,
            window: None,
            is_quiet: true,
            is_behind: true,
            left_out_before: None,
            unlisted_since: None,
            turn: 0,
            only_looked: false,
        }
    }
}

impl Walk {
    /// The same places in files with other names. The collector keeps them without their folder.
    pub fn renamed(mut self, name: impl Fn(&str) -> String) -> Self {
        for stretch in self.newest.iter_mut().chain(&mut self.older) {
            stretch.path = name(&stretch.path);
        }
        self
    }

    /// Whether it knows a place or a time to go on from.
    pub fn has_begun(&self) -> bool {
        self.newest.is_some()
    }

    /// A server that doesn't list its files doesn't say that it removed one. But then their first event is another one than
    /// before, and it can be an older one. What nobody had read of the files before is lost, up to the time that this returns.
    fn lost_before(&self, others_ended: DateTime<Utc>, written_after: TimeDelta) -> Option<DateTime<Utc>> {
        self.unlisted_since.filter(|known| *known != others_ended)?;
        // Whoever had everything only lacks what came after that.
        let had_all_at = self.ended_at.filter(|_| !self.is_behind).map(|at| at + written_after);
        let newest = self.newest.iter().map(|newest| (had_all_at.or(newest.begins(written_after)), newest));
        let unread = newest.chain(self.older.iter().map(|older| (older.begins(written_after), older)));
        let unread = unread.filter(|(begins, _)| begins.is_none_or(|begins| begins < others_ended));
        unread.map(|(_, stretch)| stretch.until.map_or(others_ended, |end| end.min(others_ended))).max()
    }

    /// Whether the next reads can get an event of this time, also one that was read before.
    pub fn asks_for(&self, at: DateTime<Utc>, written_after: TimeDelta) -> bool {
        self.newest.iter().chain(&self.older).any(|stretch| stretch.can_have(at, written_after))
    }
}

/// What one question of a step found.
pub(crate) struct Found {
    pub events: Vec<Event>,
    asked: Stretch,
}

impl Found {
    /// Whether this event of an earlier step comes once more. That happens when the step began its part again.
    pub fn replaces(&self, path: &str, offset: i64, at: DateTime<Utc>) -> bool {
        self.asked.done == 0 && self.asked.has(path, offset, at)
    }
}

/// Whose turn it is.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Next {
    pub name: usize,
    pub is_newest: bool,
    /// How many names wait for events that are just as new.
    pub names: usize,
}

/// The way of one name through one read.
pub(crate) struct Walker<'a> {
    name: &'static str,
    walk: Walk,
    files: &'a [EventFile],
    written_after: TimeDelta,
    now: DateTime<Utc>,
    is_at_the_end: bool,
    /// This read asked for the newest events.
    has_begun: bool,
    /// They are more than one read has time for, as far as somebody knows.
    has_too_many: bool,
    /// The next event takes too long for what is left of this read.
    is_waiting: bool,
    /// This read found nothing behind these places of a file, or no block begins there.
    nothing_behind: BTreeSet<(String, i64)>,
    /// The next read goes on with the newest events.
    leaves_the_newest: bool,
    /// Nobody wants older events than this.
    since: Option<DateTime<Utc>>,
    /// What this read got and nobody took.
    put_off: Vec<Stretch>,
}

/// A part that waits, and what says how new it is.
struct Waiting<Which> {
    /// The place of its file among all of them.
    file: usize,
    blocks: Range<i64>,
    end: DateTime<Utc>,
    which: Which,
}

impl<Which: Copy + Ord> Waiting<Which> {
    fn lies_behind(&self, other: &Self) -> bool {
        let is_behind = self.blocks.start >= other.blocks.end && self.blocks.start > other.blocks.start;
        self.file > other.file || self.file == other.file && is_behind
    }

    /// SQL Server writes one block behind the other and one file after the other, so what lies behind another part is newer.
    /// Times don't say that: the end of a part has room for events that are written late, and somebody can set the clock
    /// back. Where no part lies behind the other, the one with the latest end is newer.
    fn newest(mut parts: Vec<Self>) -> Option<Self> {
        let mut newest = None;
        while let Some(latest) = (0..parts.len()).max_by_key(|place| (parts[*place].end, parts[*place].which)) {
            let latest = parts.swap_remove(latest);
            parts.retain(|part| part.lies_behind(&latest));
            newest = Some(latest);
        }
        newest
    }
}

/// Whose turn it is. The newest events of each name come first, beginning with the name that waited longest. Then come older
/// ones, and of those the newest first. A name only counts with the part that it reads next. A slow server can have so little
/// time for each read that new events would always come before the older ones. So after a read without time for those, the next
/// one begins with them. If the newest ones are too many for one read, they get a second one before.
pub(crate) fn next(walkers: &[Walker<'_>], without_older: u32) -> Option<Next> {
    let waiting = || walkers.iter().enumerate().filter(|(_, walker)| !walker.is_waiting);
    let older = || {
        waiting().filter_map(|(which, walker)| {
            let Waiting { file, blocks, end, .. } = walker.newest_of_the_older()?;
            Some(Waiting { file, blocks, end, which })
        })
    };
    let older = Waiting::newest(older().collect()).map(|newest| Next {
        name: newest.which,
        is_newest: false,
        names: older().filter(|others| others.end == newest.end).count(),
    });
    let newest = || waiting().filter(|(_, walker)| !walker.is_at_the_end && !walker.leaves_the_newest);
    let newest = newest().min_by_key(|(_, walker)| walker.walk.turn).map(|(name, _)| Next {
        name,
        is_newest: true,
        names: newest().count(),
    });
    let patience = if walkers.iter().any(Walker::is_behind) { 2 } else { 1 };
    if without_older > patience { older.or(newest) } else { newest.or(older) }
}

/// What a read lacks that began `now`. Before the time `before`, it knows that something is missing for another reason.
pub(crate) fn unread(
    walkers: &[Walker<'_>],
    before: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
    compares: Compares,
) -> Option<UnreadLog> {
    // The next answers have to know if something later than this read can be missing. This one can't speak of that time,
    // which begins with the next millisecond.
    let end = now + SHOWN;
    let left_out = walkers.iter().filter_map(Walker::incomplete_before).max().map(|before| before.min(end));
    let before = left_out.max(before).map(utc);
    if walkers.iter().all(Walker::is_at_the_end) {
        return before.map(|time| UnreadLog::Before { time });
    }
    let behind = walkers.iter().filter(|walker| !walker.is_at_the_end());
    let after = behind.map(Walker::ended_at).min().flatten().map(utc);
    Some(UnreadLog::Newest { after, before, not_by_time: compares == Compares::Wrong })
}

impl<'a> Walker<'a> {
    /// SQL Server removes its oldest files, and what nobody has read of them is lost.
    pub fn new(
        name: &'static str,
        mut walk: Walk,
        Files { all: files, written_after, .. }: &'a Files,
        now: DateTime<Utc>,
    ) -> Self {
        let is_there = |stretch: &Stretch| files.iter().any(|file| file.path == stretch.path);
        let now = Compares::Right.border(now, false);
        let oldest = files.first().and_then(EventFile::others_ended);
        let lost = walk.newest.iter().chain(&walk.older).filter(|stretch| !is_there(stretch));
        let lost_before = lost.filter_map(|stretch| stretch.until.or(oldest)).max();
        let unlisted_since = oldest.filter(|_| files.iter().any(EventFile::is_pattern));
        let removed_before = unlisted_since.and_then(|since| walk.lost_before(since, *written_after));
        walk.left_out_before = walk.left_out_before.max(lost_before).max(removed_before);
        walk.unlisted_since = unlisted_since.or(walk.unlisted_since);
        walk.older.retain(is_there);
        Self {
            name,
            walk,
            files,
            written_after: *written_after,
            now,
            is_at_the_end: false,
            has_begun: false,
            has_too_many: true,
            is_waiting: false,
            nothing_behind: BTreeSet::new(),
            leaves_the_newest: false,
            since: None,
            put_off: Vec::new(),
        }
    }

    /// Nobody wants older events than this. The answer doesn't have to say that they are missing.
    pub fn since(self, since: DateTime<Utc>) -> Self {
        Self { since: Some(since), ..self }
    }

    /// Whether this read has all of the newest events.
    pub fn is_at_the_end(&self) -> bool {
        self.is_at_the_end
    }

    /// Whether only the next read can go on.
    pub fn is_waiting(&self) -> bool {
        self.is_waiting
    }

    /// Whether the last read lacked some of the newest events.
    pub fn is_behind(&self) -> bool {
        self.walk.is_behind
    }

    /// Since when a read may lack the newest events.
    pub fn ended_at(&self) -> Option<DateTime<Utc>> {
        self.walk.ended_at
    }

    /// Every older event that waits happened before this time.
    pub fn waits_before(&self) -> Option<DateTime<Utc>> {
        self.wanted().map(|(_, stretch)| self.last_end_of(stretch)).max()
    }

    /// The older ones with their places.
    fn wanted(&self) -> impl Iterator<Item = (usize, &Stretch)> {
        self.walk.older.iter().enumerate().filter(|(_, stretch)| self.is_wanted(stretch))
    }

    /// The one that comes next, and its place among them.
    fn newest_of_the_older(&self) -> Option<Waiting<usize>> {
        let file_of = |path: &str| self.files.iter().position(|file| file.path == path).unwrap_or_default();
        let part = |(which, stretch): (usize, &Stretch)| Waiting {
            file: file_of(&stretch.path),
            blocks: stretch.blocks.clone(),
            end: self.last_end_of(stretch),
            which,
        };
        Waiting::newest(self.wanted().map(part).collect())
    }

    /// The end of the file that SQL Server writes, when this read listed it.
    fn end_of_the_file(&self) -> Option<(&'a str, i64)> {
        let newest = self.files.last()?;
        Some((&newest.path, newest.bytes?))
    }

    /// Whether the file already had its first block when this read listed it, and somebody wants to see its events.
    fn is_wanted(&self, stretch: &Stretch) -> bool {
        self.end_of_the_file().is_none_or(|(path, end)| stretch.path != path || stretch.blocks.start < end)
            && self.since.is_none_or(|since| since < self.last_end_of(stretch))
    }

    /// Every event that is still unread happened at this time or later. `None` if this read had everything.
    pub fn unread_since(&self) -> Option<DateTime<Utc>> {
        let begins = |stretch: &Stretch| stretch.begins(self.written_after).unwrap_or(NO_BEGINNING);
        let newest = (!self.is_at_the_end).then(|| self.walk.newest.as_ref().map_or(NO_BEGINNING, begins));
        let older = self.walk.older.iter().filter(|stretch| self.is_wanted(stretch));
        newest.into_iter().chain(older.chain(&self.put_off).map(begins)).min()
    }

    /// Older events than this will never come. It's told once.
    pub fn take_what_is_left_out(&mut self) -> Option<DateTime<Utc>> {
        self.walk.left_out_before.take()
    }

    /// Nobody takes these events of a step now, so a later read gets them again. It can get others with them that were taken,
    /// and has to know them.
    pub fn put_off(&mut self, found: &Found, events: &[Event], compares: Compares) {
        let blocks = || events.iter().map(|event| event.offset);
        let times = || events.iter().map(|event| event.at);
        let asked = &found.asked;
        let (Some(first), Some(last)) = (blocks().min(), blocks().max()) else { return };
        let (Some(since), Some(before)) = (times().min(), times().max().map(|at| at + SHOWN)) else { return };
        let earlier = found.events.iter().map(|event| event.offset).filter(|block| *block < first);
        let earlier = earlier.max().filter(|_| !asked.path.contains('*'));
        let border = |at, earlier| compares.is_usable().then(|| compares.border(at, earlier));
        self.put_off.push(Stretch {
            behind: earlier.or(asked.behind),
            from: border(since, true),
            until: border(before, false),
            blocks: first..last + 1,
            since: Some(since),
            before: Some(before),
            ..asked.begun_again()
        });
    }

    /// What comes behind the newest events that this read got is for the next one.
    pub fn leave_the_newest(&mut self) {
        self.leaves_the_newest = true;
    }

    /// Older events than this are missing, for now or for good.
    pub fn incomplete_before(&self) -> Option<DateTime<Utc>> {
        self.waits_before().max(self.walk.left_out_before)
    }

    /// Nobody wants events before this time, because there are enough later ones. That goes for each part of its own:
    /// SQL Server writes some events late, so an older one can lie behind a newer one.
    pub fn leave_out_before(&mut self, time: DateTime<Utc>) {
        let older = std::mem::take(&mut self.walk.older);
        let (left_out, older): (Vec<_>, _) = older.into_iter().partition(|part| self.last_end_of(part) <= time);
        self.walk.left_out_before =
            left_out.iter().map(|part| self.last_end_of(part)).max().max(self.walk.left_out_before);
        self.walk.older = older;
    }

    /// The read is over, and the next one goes on with this. If more newer events are unread than that one has time for, it
    /// first asks for those that happen from now on. How fast the others followed each other then says how far it has to go
    /// back for the next ones.
    pub fn stop(mut self, compares: Compares) -> Walk {
        if self.has_begun {
            self.walk.is_behind = !self.is_at_the_end;
        }
        if self.has_begun
            && self.has_too_many
            && !self.is_at_the_end
            && !self.leaves_the_newest
            && let Some(mut newest) = self.walk.newest.take()
        {
            let is_known = newest.behind.is_some() || newest.from.is_some() || newest.done > 0;
            if is_known && self.files.last().is_some_and(|file| file.path == newest.path) {
                self.split(&mut newest, self.now, compares);
            }
            self.walk.newest = Some(newest);
        }
        for stretch in std::mem::take(&mut self.put_off) {
            self.waits(stretch);
        }
        if self.files.iter().any(EventFile::is_pattern) {
            self.keep_only_times(compares);
        }
        let mut older = std::mem::take(&mut self.walk.older);
        older.retain(|stretch| self.since.is_none_or(|since| since < self.last_end_of(stretch)));
        if let Some((_, closed)) = self.files.split_last() {
            // Whoever only has the walk doesn't know when a file ended.
            for older in older.iter_mut().filter(|older| closed.iter().any(|file| file.path == older.path)) {
                older.before = Some(self.end_of(older));
            }
        }
        Walk { older, ..self.walk }
    }

    /// Without the names of the files only a time is good for the next read. SQL Server can have removed a file until then,
    /// and nobody would know how many events it has to skip. So whoever got a part of the events begins with the same ones
    /// again. A shorter time has fewer of them. If there is no shorter one, nobody ever gets the others.
    fn keep_only_times(&mut self, compares: Compares) {
        self.walk.newest = self.walk.newest.take().map(|newest| newest.begun_again());
        for older in std::mem::take(&mut self.walk.older) {
            let is_a_part = older.done > 0;
            let failed = older.failed + usize::from(is_a_part);
            let mut older = older.begun_again();
            let half = self.length_of(&older) / 2;
            if is_a_part && self.split_off(&mut older, half, compares) {
                self.walk.older.push(older);
            } else if failed < MOST_TRIES {
                self.walk.older.push(Stretch { failed, ..older });
            } else {
                self.walk.left_out_before = self.walk.left_out_before.max(Some(self.last_end_of(&older)));
            }
        }
    }

    /// Every event of it happened before this time, unless somebody set the clock back.
    fn end_of(&self, stretch: &Stretch) -> DateTime<Utc> {
        // An event can have happened in the very millisecond in which the read asked for the time.
        self.end_if_it_goes_on_until(self.now + SHOWN, stretch)
    }

    /// The same if somebody set the clock back. Then an event can be later than this read, and whoever says since when
    /// nothing is missing has to know that.
    fn last_end_of(&self, stretch: &Stretch) -> DateTime<Utc> {
        self.end_if_it_goes_on_until(self.now + SET_BACK, stretch)
    }

    fn end_if_it_goes_on_until(&self, now: DateTime<Utc>, stretch: &Stretch) -> DateTime<Utc> {
        let next = || Some(self.files.iter().skip_while(|file| file.path != stretch.path).nth(1)?.began? + SET_BACK);
        let end = stretch.until.or_else(next).unwrap_or(now);
        stretch.before.map_or(end, |before| before.min(end))
    }

    /// How long the time is in which its events can have happened.
    fn length_of(&self, stretch: &Stretch) -> TimeDelta {
        let file = self.files.iter().find(|file| file.path == stretch.path);
        let began = || file?.began?.checked_sub_signed(self.written_after);
        (self.end_of(stretch) - stretch.from.or_else(began).unwrap_or(NO_BEGINNING)).max(SHOWN)
    }

    /// One statement for the next events of this name. There are more if nobody knows yet how the server compares a time, or
    /// if the time can't be compared. Each of them can find something.
    pub async fn step<R: SqlServerSession>(
        &mut self,
        steps: &mut Steps<'_, R>,
        turn: u64,
        Next { is_newest, names, .. }: Next,
    ) -> Result<Vec<Found>> {
        let turn_before = std::mem::replace(&mut self.walk.turn, turn);
        let is_first = is_newest && !self.has_begun;
        self.has_begun |= is_newest;
        let compares = steps.learned.compares;
        let next = if is_newest { Some(self.newest()) } else { self.older(steps) };
        let Some(mut stretch) = next else { return Ok(Vec::new()) };
        if let Some(since) = self.since.filter(|_| compares.is_usable()) {
            stretch.only_since(compares.border(since, true));
        }
        let in_time = steps.in_time(stretch.done, names);
        let mut size = in_time.clamp(1, steps.in_an_answer());
        if stretch.is_a_try() {
            size = size.min(FIRST_STEP);
        }
        let of_a_read = steps.of_a_read(is_newest);
        // The last read left a part of a block, and no time says what came since. That is behind the block. As long as no read
        // had to find out how the server compares a time, there were never too many events.
        let is_known = compares != Compares::Unknown;
        let only_looked = is_first && std::mem::take(&mut self.walk.only_looked);
        let is_in_a_block = is_first && !only_looked && stretch.done > 0 && is_known && !compares.has_a_value(self.now);
        if is_in_a_block && let Some(first) = self.jump(&mut stretch, steps).await? {
            self.put_back(stretch, is_newest);
            return Ok(vec![first]);
        }
        if size < stretch.done / 4 {
            // The function returns what was read behind the last whole block again. A shorter time has fewer events of that.
            let in_a_read = steps.events_in(of_a_read, stretch.done).unwrap_or(usize::MAX);
            let is_never = in_a_read < stretch.done / 4;
            if (is_never || !steps.is_measured) && self.take_a_quarter(&mut stretch, compares) {
                self.put_back(stretch, is_newest);
                return Ok(Vec::new());
            }
            if is_never
                && is_newest
                && !only_looked
                && let Some(first) = self.jump(&mut stretch, steps).await?
            {
                self.put_back(stretch, is_newest);
                return Ok(vec![first]);
            }
            // The next read has the time for much more of them, if this name comes before the others there. But if this one still
            // has most of its time, or if only an answer has no room for more, that one would get no more either.
            let is_all = in_time >= FIRST_STEP.max(in_a_read / 2);
            if steps.is_measured && in_time < stretch.done / 4 && !is_all {
                (self.is_waiting, self.walk.turn, self.walk.only_looked) = (true, turn_before, is_in_a_block);
                self.put_back(stretch, is_newest);
                return Ok(Vec::new());
            }
            // The first question of a read goes on in any case, so it should bring something for its time. It also says how long
            // an event takes now: the server can be faster than it was.
            size = size.max(FIRST_STEP.min(steps.in_an_answer()));
        }
        let asked = stretch.clone();
        let Some(answer) = steps.ask(self.name, &asked, compares, size).await? else {
            return Ok(self.cannot_go_on(stretch, is_newest, steps).await?.into_iter().collect());
        };
        if !answer.is_of_the_time {
            // It passed the test with one event, and still others came. From now on only their place counts.
            steps.learned.compares = Compares::Wrong;
            return Err(invalid_data());
        }
        stretch.go_behind(&answer.events);
        let further = if answer.is_whole {
            self.read_all_of(stretch, is_newest, steps);
            None
        } else {
            self.read_a_part_of(stretch, is_newest, &asked, &answer.events, steps).await?
        };
        let events = answer.events.into_iter().filter(|event| asked.blocks.contains(&event.offset)).collect();
        Ok([Found { events, asked }].into_iter().chain(further).collect())
    }

    /// What nobody has read of the newest events.
    fn newest(&mut self) -> Stretch {
        let known = self.walk.newest.take();
        known.filter(|newest| self.files.iter().any(|file| file.path == newest.path)).unwrap_or_else(|| {
            // Nobody has read anything so far, or SQL Server has removed the file since. Then all others are newer.
            self.skip_to_the_newest_file(None)
        })
    }

    /// The newest events are in the newest file. What is left of this one waits, and so do the files between them.
    fn skip_to_the_newest_file(&mut self, rest: Option<Stretch>) -> Stretch {
        let (newest, others) = self.files.split_last().expect("a server without a list of its files has a pattern");
        let read = rest.as_ref().and_then(|rest| others.iter().position(|file| file.path == rest.path));
        let between = others.iter().skip(read.map_or(0, |read| read + 1)).map(Stretch::of);
        self.walk.older.extend(rest.into_iter().chain(between));
        Stretch::of(newest)
    }

    /// The newest events that had to wait, and no more of them than a step probably has time for.
    fn older<R: SqlServerSession>(&mut self, steps: &Steps<'_, R>) -> Option<Stretch> {
        let learned = &*steps.learned;
        let newest = self.newest_of_the_older()?;
        let mut stretch = self.walk.older.remove(newest.which);
        if let Some((path, end)) = self.end_of_the_file()
            && stretch.path == path
            && stretch.blocks.end > end
        {
            if self.end_of(&stretch) > self.now - self.written_after {
                // SQL Server can still write an event of this time. That comes into a later block.
                self.waits(stretch.behind_the_end(end, learned.ends.get(path).copied()));
            }
            stretch.blocks.end = end;
        }
        // Behind events that were read, a part of the time only helps if it begins after them.
        let unread = stretch.reached.map_or(self.length_of(&stretch), |reached| self.end_of(&stretch) - reached);
        let window = match stretch.events_in(unread).filter(|_| self.walk.is_quiet) {
            Some(events) if steps.fits(events, stretch.done, (STEP, steps.text_of_an_answer())) => None,
            Some(_) => stretch.middle_of(unread).map(|middle| unread - middle),
            None => self.walk.window,
        };
        if let Some(window) = window.filter(|window| *window < unread) {
            self.split_off(&mut stretch, window, learned.compares);
        }
        Some(stretch)
    }

    fn read_all_of<R: SqlServerSession>(&mut self, mut stretch: Stretch, is_newest: bool, steps: &Steps<'_, R>) {
        // As many events as fit into a step, if they follow each other as they did in this time. How many are new says nothing
        // about the older ones, unless they were split a moment ago.
        let length = self.length_of(&stretch);
        if stretch.from.is_some() && (!is_newest || self.walk.window == Some(length)) {
            // In a quiet time it doesn't matter how long the server needs for an event.
            let more = steps.expected().checked_div(stretch.done).unwrap_or(LONGER).clamp(1, LONGER);
            self.walk.window = length.checked_mul(more as i32).or(Some(TimeDelta::MAX));
            self.walk.is_quiet = stretch.done == 0;
        }
        if !is_newest {
            self.expects_late_ones(&stretch, steps.learned.compares);
            return;
        }
        let next = self.files.iter().skip_while(|file| file.path != stretch.path).nth(1);
        if let Some(next) = next {
            stretch = Stretch::of(next);
        } else {
            let compares = steps.learned.compares;
            let written_since = compares.is_usable().then(|| compares.border(self.now - self.written_after, true));
            if let Some((path, end)) = self.end_of_the_file() {
                // SQL Server writes some events late. They are in the next blocks, and belong to nobody else.
                for older in self.walk.older.iter_mut().filter(|older| older.path == path) {
                    older.blocks.end = older.blocks.end.min(end);
                }
                self.walk.older.retain(|older| !older.blocks.is_empty());
                let is_waiting = self.walk.older.iter().any(|older| older.path == path);
                let written_since = written_since.filter(|_| is_waiting);
                let known = steps.learned.ends.get(path).copied();
                stretch.go_to_the_end(end, known, self.now - self.written_after, written_since);
            } else {
                // Without a list of its files, the server doesn't say where they end. Whoever waits gets what comes late.
                let waits_until = self.walk.older.iter().filter_map(|older| older.until).max();
                let since = Some(self.now - self.written_after);
                stretch = Stretch { from: written_since.max(waits_until), since, ..stretch.begun_again() };
            }
            (self.is_at_the_end, self.walk.ended_at) = (true, Some(self.now - self.written_after));
        }
        self.walk.newest = Some(stretch);
    }

    /// SQL Server can still write an event of a time that a read has all events of. Without a list of its files nothing says
    /// where that event comes, so the next read asks for this time again. That is no more than this one had time for.
    fn expects_late_ones(&mut self, read: &Stretch, compares: Compares) {
        let since = self.now - self.written_after;
        if !read.path.contains('*') || self.end_of(read) <= since {
            return;
        }
        let from = read.from.max(compares.is_usable().then(|| compares.border(since, true)));
        if let Some(newest) = self.walk.newest.take_if(|newest| newest.from > from) {
            self.walk.newest = Some(Stretch { from, ..newest.begun_again() });
        }
    }

    async fn read_a_part_of<R: SqlServerSession>(
        &mut self,
        mut stretch: Stretch,
        is_newest: bool,
        asked: &Stretch,
        events: &[Event],
        steps: &mut Steps<'_, R>,
    ) -> Result<Option<Found>> {
        let rate = Rate::of(events, self.end_of(&stretch));
        let fits_a_read = steps.fits(rate.rest(), stretch.done, (READING, steps.bytes_left(0)));
        let is_in_an_old_file = self.files.last().is_some_and(|newest| newest.path != stretch.path);
        let (mut fits, mut further) = (fits_a_read, None);
        if is_newest {
            // They are wanted now. If this read is over, the next one can still get all of them.
            self.has_too_many = !fits_a_read;
            let left = (READING.saturating_sub(steps.elapsed()), steps.bytes_left(steps.bytes));
            fits = fits_a_read && steps.is_over() || steps.fits(rate.rest(), stretch.done, left);
        }
        if !fits {
            if is_newest && is_in_an_old_file {
                stretch = self.skip_to_the_newest_file(Some(stretch));
            } else {
                steps.can_compare(self.name, asked, events).await?;
                let is_long_ago = is_newest && rate.left > RECENTLY;
                let window = if is_long_ago { RECENTLY } else { rate.window_with(steps.expected()) };
                if !is_newest {
                    // The next step looks behind these for the last ones.
                    self.walk.window = Some(window);
                } else if self.split_off(&mut stretch, window, steps.learned.compares) {
                    self.walk.window = Some(self.length_of(&stretch));
                } else {
                    further = self.jump(&mut stretch, steps).await?;
                }
            }
        }
        self.put_back(stretch, is_newest);
        Ok(further)
    }

    fn put_back(&mut self, stretch: Stretch, is_newest: bool) {
        if is_newest {
            self.walk.newest = Some(stretch);
        } else {
            self.walk.older.push(stretch);
        }
    }

    /// Only the last part of its time stays, and everything before that waits. Without a time that the server can compare,
    /// it stays as it is.
    fn split_off(&mut self, stretch: &mut Stretch, window: TimeDelta, compares: Compares) -> bool {
        self.end_of(stretch).checked_sub_signed(window).is_some_and(|at| self.split(stretch, at, compares))
    }

    fn take_a_quarter(&mut self, stretch: &mut Stretch, compares: Compares) -> bool {
        let is_split = self.split_off(stretch, self.length_of(stretch) / 4, compares);
        if is_split {
            // It begins with a whole millisecond, so it can be a little longer than a quarter.
            self.walk.window = Some(self.length_of(stretch));
        }
        is_split
    }

    fn split(&mut self, stretch: &mut Stretch, at: DateTime<Utc>, compares: Compares) -> bool {
        if !compares.is_usable() {
            return false;
        }
        let first = stretch.from.unwrap_or(NO_BEGINNING) + SHOWN;
        let last = stretch.until.map_or(self.now, |until| until - SHOWN);
        if last < first {
            return false;
        }
        let at = at.clamp(first, last);
        let borders = [compares.border(at, true), compares.border(at, false)];
        let Some(at) = borders.into_iter().find(|at| (first..=last).contains(at)) else { return false };
        let older = stretch.split(at);
        self.waits(older);
        true
    }

    fn waits(&mut self, older: Stretch) {
        self.walk.older.push(older);
        if self.walk.older.len() > 2 * MOST_FILES {
            let ends = self.walk.older.iter().map(|stretch| self.last_end_of(stretch));
            if let Some((before, oldest)) = ends.zip(0..).min() {
                self.walk.older.remove(oldest);
                self.walk.left_out_before = self.walk.left_out_before.max(Some(before));
            }
        }
    }

    /// For the hours in which no value has the bits of an event's time. A question for one event behind a block gives the
    /// next block, however many events that one has. And in a flood nearly every block is full. So when two in a row have
    /// the same distance, the others probably have it, too: this tries a place near the end of the file, and goes half as
    /// far as long as the server refuses it because no block begins there. A block that wasn't full breaks the pattern, and
    /// then it goes on from block to block until two distances are the same again.
    ///
    /// Whatever is in front of the last block that it reaches waits. The first event behind it is read. `None` if nothing is
    /// behind this one, as far as somebody knows.
    async fn jump<R: SqlServerSession>(
        &mut self,
        stretch: &mut Stretch,
        steps: &mut Steps<'_, R>,
    ) -> Result<Option<Found>> {
        let (Some(mut block), Some(latest)) = (stretch.last, stretch.latest) else { return Ok(None) };
        let file = self.files.iter().find(|file| file.path == stretch.path);
        let Some(end) = file.and_then(|file| file.bytes).filter(|_| !steps.is_over()) else { return Ok(None) };
        let since = latest - self.written_after;
        let Some(mut next) = self.first_behind(stretch, steps, block, since).await? else { return Ok(None) };
        let mut usual = stretch.behind.map(|before| block - before);
        let mut refused = None;
        while !steps.is_over() && next.offset + (next.offset - block) < end {
            let distance = next.offset - block;
            if usual != Some(distance) {
                refused = None;
            } else if let Some((place, event)) =
                self.far_ahead(stretch, steps, (next.offset, distance, end), &mut refused, since).await?
            {
                (block, next) = (place, event);
                continue;
            }
            usual = Some(distance);
            if steps.is_over() {
                break;
            }
            let Some(event) = self.first_behind(stretch, steps, next.offset, since).await? else { break };
            (block, next) = (next.offset, event);
        }
        let older = stretch.split_behind(block, next.at, self.written_after);
        self.waits(older);
        let (asked, events) = (stretch.clone(), vec![next]);
        stretch.go_behind(&events);
        Ok(Some(Found { events, asked }))
    }

    /// The first event behind this block. No read asks again for a place where it found nothing.
    async fn first_behind<R: SqlServerSession>(
        &mut self,
        stretch: &Stretch,
        steps: &mut Steps<'_, R>,
        block: i64,
        since: DateTime<Utc>,
    ) -> Result<Option<Event>> {
        let place = (stretch.path.clone(), block);
        if self.nothing_behind.contains(&place) {
            return Ok(None);
        }
        let first = steps.first_behind(self.name, stretch, block, since).await?;
        if first.is_none() {
            self.nothing_behind.insert(place);
        }
        Ok(first)
    }

    /// The farthest block that the server knows at this distance, and the first event behind it. The function returns what
    /// comes behind a block, so the last one is no use. `refused` is the nearest place that the server didn't take.
    async fn far_ahead<R: SqlServerSession>(
        &mut self,
        stretch: &Stretch,
        steps: &mut Steps<'_, R>,
        (block, distance, end): (i64, i64, i64),
        refused: &mut Option<i64>,
        since: DateTime<Utc>,
    ) -> Result<Option<(i64, Event)>> {
        let last = end - 2 * distance;
        // The file ends where its last block ends, whatever broke the pattern before.
        let from_the_end = refused.is_none().then_some(last);
        let blocks = (refused.map_or(last, |refused| refused - distance) - block) / distance;
        let halves = successors(Some(blocks), |blocks| Some(blocks / 2)).take_while(|blocks| *blocks > 0);
        let mut places: Vec<_> =
            from_the_end.into_iter().chain(halves.map(|blocks| block + blocks * distance)).collect();
        places.retain(|place| *place > block);
        places.dedup();
        for place in places {
            if steps.is_over() {
                break;
            }
            if let Some(event) = self.first_behind(stretch, steps, place, since).await? {
                return Ok(Some((place, event)));
            }
            if (place - block) % distance == 0 {
                *refused = Some(place);
            }
        }
        // The next block isn't at this distance either, or there was no time to ask.
        refused.get_or_insert(block + distance);
        Ok(None)
    }

    /// The function returns the events again that were read behind the last whole block, so there can be too many of them.
    /// A shorter time has fewer. If even the shortest has too many, nobody ever gets the rest of this block, and it must not
    /// hide what comes behind it.
    async fn cannot_go_on<R: SqlServerSession>(
        &mut self,
        mut stretch: Stretch,
        is_newest: bool,
        steps: &mut Steps<'_, R>,
    ) -> Result<Option<Found>> {
        let mut further = None;
        if stretch.done == 0 || !self.take_a_quarter(&mut stretch, steps.learned.compares) {
            stretch.failed += 1;
            if is_newest {
                further = self.jump(&mut stretch, steps).await?;
            }
        }
        if is_newest || stretch.failed < MOST_TRIES {
            self.put_back(stretch, is_newest);
            return Ok(further);
        }
        self.walk.left_out_before = self.walk.left_out_before.max(Some(self.last_end_of(&stretch)));
        if let Some(last) = stretch.last.filter(|last| !stretch.path.contains('*') && last + 1 < stretch.blocks.end) {
            let blocks = stretch.blocks.start.max(last + 1)..stretch.blocks.end;
            self.walk.older.push(Stretch { behind: Some(last), blocks, ..stretch.begun_again() });
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests;
