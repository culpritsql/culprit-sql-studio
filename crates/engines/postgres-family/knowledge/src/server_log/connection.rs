//! Follows the log of a server through a connection, where nobody can give the collector a file.
//!
//! A monitoring login may list the files of the log and not read them. The server has a function for that, but it opens
//! every file of the server, also the one with the password hashes. So an administrator creates a small function with the
//! script in the guide, which opens files of the log only. The bytes stay in memory: no error and no message has a part of
//! them.

use super::{OwnDeadlock, StructuredFormat, failure::LogFailure, failure::qualified_timestamp, follow};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use culprit_model::{
    Error, Result, UtcInstant,
    coverage::{SkippedEntries, UnreadFiles},
    error::{DeclaredRight, SourceRefusal},
    error_detail::CollectionStop,
    i18n::CatalogKey,
    plan::{NativeLogLimits, digest},
};
use culprit_protocol::{
    CollectionBudget, FileFeedPosition, FileFeedRange,
    followed_log::{DecodedPage, LogBytes, LogFile, LogPositions, LogSection, Turn},
    text_query::{QueryRead, Row, query, query_one},
};
use serde::Serialize;

/// What the script in the guide creates.
pub const READS_LOG: &[DeclaredRight] =
    &[DeclaredRight::everywhere("USAGE ON SCHEMA culprit + EXECUTE ON FUNCTION culprit.read_log")];
/// The server lets only some logins list the files of its log.
pub const LISTS_LOG: &[DeclaredRight] = &[DeclaredRight::everywhere("pg_monitor")];

/// Creates the function for the login `culprit_reader`. The guide shows the same text.
pub const SCRIPT: &str = include_str!("read_log.sql");

/// The function gives no more with one call.
const PART: u64 = 1024 * 1024;
/// A read takes so many parts of the log.
const PARTS: u64 = 4;
const AT_ONCE: u64 = PARTS * PART;
/// What an engine declares for one answer, so that a whole part fits.
pub const PAGE_BYTES: u32 = 2 * PART as u32;
/// What an engine declares for a read and its capture. A failure takes more bytes there than in the log, so a read takes at
/// most half of them from the log. Otherwise a full one could never be saved, and the next read would begin there again.
pub const CAPTURE_BYTES: u32 = 2 * AT_ONCE as u32;
/// The most statements of a read. It asks so many if it goes on further down in its file, and the entry there ends at once.
pub const MOST_QUERIES: u32 = 12;
/// If more than this is unread, the next read goes on at the newest entries. Otherwise the collector would report what
/// happened an hour ago while the server is in trouble now.
const MOST_BEHIND: u64 = 4 * AT_ONCE;
/// Of so many files, the newest ones, the server says how they begin.
const FILES: usize = 8;
/// Both logs begin with the time of their first entry.
const BEGINNING: u64 = 128;

/// How the log of this server can be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Access {
    pub format: StructuredFormat,
    function: Function,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Function {
    /// The one that our script creates.
    Ours,
    /// The server's own one, if somebody gave it to the login. We never ask for that.
    Native,
}

/// Names of functions and types that only an administrator can have changed. Somebody else could create our function before
/// the administrator does, and the owner of a schema can put another function in its place at any time. So ours counts only if
/// it runs with the rights of its owner, and if that owner and the owner of the schema can read every file anyway.
pub const ACCESS_SQL: &str = "SELECT pg_catalog.current_setting('log_destination') AS destinations, \
pg_catalog.current_setting('logging_collector') AS writes_files, \
pg_catalog.has_function_privilege('pg_catalog.pg_ls_logdir()', 'EXECUTE') AS lists, \
pg_catalog.has_function_privilege('pg_catalog.pg_read_binary_file(text,bigint,bigint,boolean)', 'EXECUTE') \
AND pg_catalog.pg_has_role('pg_read_all_settings', 'USAGE') AS reads_files, \
f.may_execute IS NOT NULL AS has_function, coalesce(f.may_execute, false) AS reads_log \
FROM (SELECT) AS one LEFT JOIN (SELECT pg_catalog.has_schema_privilege(n.oid, 'USAGE') \
AND pg_catalog.has_function_privilege(f.oid, 'EXECUTE') AS may_execute \
FROM pg_catalog.pg_proc f JOIN pg_catalog.pg_namespace n ON n.oid = f.pronamespace \
WHERE n.nspname = 'culprit' AND f.proname = 'read_log' \
AND f.proargtypes = '25 20 23'::pg_catalog.oidvector AND f.prorettype = 17 AND f.prosecdef \
AND (SELECT pg_catalog.bool_and(\
pg_catalog.has_function_privilege(o.id, 'pg_catalog.pg_read_binary_file(text,bigint,bigint,boolean)', 'EXECUTE') \
AND pg_catalog.has_function_privilege(o.id, 'pg_catalog.pg_ls_logdir()', 'EXECUTE') \
AND pg_catalog.pg_has_role(o.id, 'pg_read_all_settings', 'USAGE')) \
FROM (VALUES (f.proowner), (n.nspowner)) AS o(id))) AS f ON true";

/// What an engine says about a server whose log can't be read yet, by what is missing. Nothing but this read needs any of it,
/// so a server without it is as it should be. Each text has the missing thing as `needs`.
#[derive(Clone, Copy)]
pub struct Steps {
    /// The server writes a log that a program can read.
    pub writes_log: CatalogKey<'static>,
    /// The login has [`LISTS_LOG`].
    pub lists_log: CatalogKey<'static>,
    /// Somebody has created our function in this database. Its owner and the one of its schema have the rights that the script
    /// gives.
    pub has_function: CatalogKey<'static>,
    /// The login has [`READS_LOG`].
    pub reads_log: CatalogKey<'static>,
    /// The server has written something into it. That comes by itself, and on a quiet server it can take days.
    pub first_entry: CatalogKey<'static>,
}

impl Access {
    pub async fn read(reader: &mut (impl QueryRead + ?Sized), steps: Steps) -> Result<Self> {
        let missing = |needs, step| Err(SourceRefusal::not_set_up(needs, step).into_error());
        let answer = query_one(reader, ACCESS_SQL).await?.ok_or_else(invalid)?;
        let destinations = answer.string("destinations");
        let mut destinations = destinations.split(',').map(str::trim);
        let format = match (destinations.clone().any(|to| to == "jsonlog"), destinations.any(|to| to == "csvlog")) {
            (true, _) => Some(StructuredFormat::Json),
            (false, true) => Some(StructuredFormat::Csv),
            (false, false) => None,
        };
        let Some(format) = format.filter(|_| answer.flag("writes_files")) else {
            return missing("log_destination", steps.writes_log);
        };
        if !answer.flag("lists") {
            return missing(LISTS_LOG[0].right, steps.lists_log);
        }
        let function = match (answer.flag("reads_log"), answer.flag("reads_files")) {
            (true, _) => Function::Ours,
            (false, true) => Function::Native,
            (false, false) if answer.flag("has_function") => return missing(READS_LOG[0].right, steps.reads_log),
            (false, false) => return missing("culprit.read_log", steps.has_function),
        };
        Ok(Self { format, function })
    }

    /// As the server calls it in `log_destination`.
    fn destination(self) -> &'static str {
        match self.format {
            StructuredFormat::Json => "jsonlog",
            StructuredFormat::Csv13 | StructuredFormat::Csv => "csvlog",
        }
    }

    /// The part of a file as the server's `bytea`. `name` is an expression. The types are those that [`ACCESS_SQL`] has looked
    /// for. With plain numbers, the server would prefer a `read_log(text, integer, integer)` of somebody else.
    fn part(self, name: &str, from: u64, count: u64) -> String {
        match self.function {
            Function::Ours => {
                format!("culprit.read_log({name}::pg_catalog.text, {from}::pg_catalog.int8, {count}::pg_catalog.int4)")
            }
            Function::Native => format!(
                "pg_catalog.pg_read_binary_file(pg_catalog.current_setting('log_directory') || '/' || {name}, \
                 {from}, {count}, true)"
            ),
        }
    }

    /// The newest files of the log with their beginnings. Only the ending tells them from the server's other logs in the
    /// same folder.
    pub fn files_sql(self) -> String {
        format!(
            "SELECT f.name, f.size, f.files, pg_catalog.encode({}, 'base64') AS beginning FROM (SELECT name, size, \
             pg_catalog.count(*) OVER () AS files FROM pg_catalog.pg_ls_logdir() WHERE {} ORDER BY modification DESC, \
             name DESC LIMIT {FILES}) AS f",
            self.part("f.name", 0, BEGINNING),
            self.is_of_this_log(),
        )
    }

    fn is_of_this_log(self) -> String {
        let ending = match self.format {
            StructuredFormat::Json => ".json",
            StructuredFormat::Csv13 | StructuredFormat::Csv => ".csv",
        };
        format!(
            "pg_catalog.right(name, {}) = '{ending}' AND pg_catalog.strpos(name, pg_catalog.chr(92)) = 0",
            ending.len()
        )
    }

    pub fn part_sql(self, name: &str, from: u64, count: u64) -> String {
        format!("SELECT pg_catalog.encode({}, 'base64') AS part", self.part(&literal(name), from, count))
    }

    /// The checksums of these parts, so that the server doesn't send them twice.
    pub fn checksum_sql(self, name: &str, from: u64, count: u64) -> String {
        let parts = parts(from, count).enumerate().map(|(index, (from, count))| {
            let part = self.part(&literal(name), from, count);
            format!("pg_catalog.encode(pg_catalog.sha256({part}), 'hex') AS part_{index}")
        });
        format!("SELECT {}", parts.collect::<Vec<_>>().join(", "))
    }

    pub fn size_sql(self, name: &str) -> String {
        format!("SELECT size FROM pg_catalog.pg_ls_logdir() WHERE name = {}", literal(name))
    }
}

/// Each statement as a server can get it, in both formats and with either function.
pub fn statements() -> Vec<String> {
    let mut statements = vec![ACCESS_SQL.to_owned()];
    for (format, name) in [(StructuredFormat::Json, "postgresql.json"), (StructuredFormat::Csv, "postgresql.csv")] {
        for function in [Function::Ours, Function::Native] {
            let access = Access { format, function };
            let (part, checksum) = (access.part_sql(name, 0, PART), access.checksum_sql(name, 0, PART));
            statements.extend([access.files_sql(), part, checksum]);
        }
        statements.push(Access { format, function: Function::Ours }.size_sql(name));
    }
    statements
}

fn parts(from: u64, count: u64) -> impl Iterator<Item = (u64, u64)> {
    (from..from + count).step_by(PART as usize).map(move |start| (start, (from + count - start).min(PART)))
}

/// The list leaves out names with a backslash.
fn literal(name: &str) -> String {
    format!("'{}'", name.replace('\'', "''"))
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

/// So much of a file fits into an answer of this size. In base64, 57 bytes are a line of 76 characters and its line break.
fn part_within(page_bytes: u32) -> u64 {
    (u64::from(page_bytes) / 77 * 57).min(PART)
}

/// The server writes a line break after each 76 characters.
fn bytes_of(answer: &Row, column: &str) -> Result<Vec<u8>> {
    let mut text = answer.text(column).ok_or_else(|| CollectionStop::SourceChanged.error())?.into_bytes();
    text.retain(|byte| !byte.is_ascii_whitespace());
    STANDARD.decode(text).map_err(|_| invalid())
}

/// A file that has the beginning of an entry, and how long it was when the server listed it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ListedFile {
    file: LogFile,
    size: u64,
}

/// A file on the server. Some statements bring more than was asked for, so that the next question needs none.
struct ServerFile<'a, R: ?Sized> {
    reader: &'a mut R,
    access: Access,
    name: String,
    /// What the list said. Whoever asks a second time wants to know whether it has changed.
    listed: Option<u64>,
    size: u64,
    /// The most that one answer has room for.
    part: u64,
    /// So many more bytes may come before anybody asks for them.
    ahead: u64,
    held: Held,
}

/// Bytes of the file from this place on.
#[derive(Default)]
struct Held {
    from: u64,
    bytes: Vec<u8>,
}

impl Held {
    fn end(&self) -> u64 {
        self.from + self.bytes.len() as u64
    }

    fn part(&self, from: u64, count: u64) -> Option<&[u8]> {
        let start = usize::try_from(from.checked_sub(self.from)?).ok()?;
        self.bytes.get(start..start.checked_add(usize::try_from(count).ok()?)?)
    }
}

impl<'a, R: QueryRead + ?Sized> ServerFile<'a, R> {
    fn new(reader: &'a mut R, access: Access, listed: &ListedFile, part: u64, ahead: u64) -> Self {
        let (name, size) = (listed.file.name.clone(), listed.size);
        Self { reader, access, name, listed: Some(size), size, part, ahead, held: Held::default() }
    }

    async fn fetch(&mut self, from: u64, count: u64) -> Result<Vec<u8>> {
        let sql = self.access.part_sql(&self.name, from, count);
        let answer = query_one(self.reader, &sql).await?.ok_or_else(invalid)?;
        bytes_of(&answer, "part")
    }
}

#[async_trait::async_trait]
impl<R: QueryRead + ?Sized> LogBytes for ServerFile<'_, R> {
    async fn length(&mut self) -> Result<u64> {
        if let Some(size) = self.listed.take() {
            return Ok(size);
        }
        let sql = self.access.size_sql(&self.name);
        let answer = query_one(self.reader, &sql).await?.ok_or_else(|| CollectionStop::SourceChanged.error())?;
        size_of(&answer)
    }

    async fn bytes(&mut self, from: u64, count: usize) -> Result<Vec<u8>> {
        let end = from + count as u64;
        let goes_on = (self.held.from..=self.held.end()).contains(&from);
        let mut held = if goes_on { std::mem::take(&mut self.held) } else { Held { from, bytes: Vec::new() } };
        while held.end() < end {
            let at = held.end();
            // What follows is probably asked for next.
            let wanted = (self.size.max(end) - at).min(self.ahead.max(end - at)).min(self.part);
            let part = self.fetch(at, wanted).await?;
            self.ahead = self.ahead.saturating_sub(wanted);
            if (part.len() as u64) < (end - at).min(self.part) {
                return Err(CollectionStop::SourceChanged.error());
            }
            held.bytes.extend(part);
        }
        let part = held.part(from, count as u64).map(<[u8]>::to_vec).ok_or_else(invalid);
        // A look at the end of the last read doesn't cost the newest entries, which would have to come again.
        if held.bytes.len() >= self.held.bytes.len() {
            self.held = held;
        }
        part
    }

    async fn still_has(&mut self, from: u64, read: &[u8]) -> Result<bool> {
        // The bytes before it show that it's the file of the last read, so they have to be there still.
        let (from, read) =
            match self.held.part(self.held.from, (from + read.len() as u64).saturating_sub(self.held.from)) {
                Some(held) if self.held.from <= from => (self.held.from, held),
                _ => (from, read),
            };
        if read.is_empty() {
            return Ok(true);
        }
        let sql = self.access.checksum_sql(&self.name, from, read.len() as u64);
        let answer = query_one(self.reader, &sql).await?.ok_or_else(invalid)?;
        Ok(read
            .chunks(PART as usize)
            .enumerate()
            .all(|(index, part)| answer.text(&format!("part_{index}")).is_some_and(|there| there == digest(part))))
    }
}

fn size_of(answer: &Row) -> Result<u64> {
    answer.unsigned_text("size")?.and_then(|size| size.parse().ok()).ok_or_else(invalid)
}

/// The newest files of the log in the order in which the server began them, and whether it has older ones.
async fn listed(
    reader: &mut (impl QueryRead + ?Sized),
    access: Access,
    steps: Steps,
) -> Result<(Vec<ListedFile>, bool)> {
    let answers = query(reader, &access.files_sql()).await?;
    let all = answers.first().map(|answer| answer.unsigned_text("files")).transpose()?.flatten();
    let has_more = all.is_some_and(|all| all.parse::<u64>().is_ok_and(|all| all > answers.len() as u64));
    let (mut files, mut has_bytes) = (Vec::with_capacity(answers.len()), false);
    for answer in &answers {
        // The server can have begun a file without an entry in it yet.
        let beginning = bytes_of(answer, "beginning")?;
        has_bytes |= !beginning.is_empty();
        let Some(began) = access.format.began(&beginning).map(str::to_owned) else { continue };
        let name = answer.text("name").ok_or_else(invalid)?;
        // The server shows no number of the file. A name that it uses again begins at another time.
        let file_id = digest(&json(&("server-log-file-v1", &name, &began))?);
        files.push(ListedFile { file: LogFile { began, name, file_id }, size: size_of(answer)? });
    }
    // The server says itself that it writes this log. So nothing is wrong, and only the first entry hasn't come yet.
    if !has_bytes {
        return Err(SourceRefusal::not_set_up(access.destination(), steps.first_entry).into_error());
    }
    files.sort_unstable_by(|one, other| one.file.cmp(&other.file));
    Ok((files, has_more))
}

fn json(value: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| invalid())
}

/// Where a read goes on.
#[derive(Debug, PartialEq, Eq)]
struct Next {
    /// Its place in the list.
    index: usize,
    segment: u64,
    is_closed: bool,
    left_out: UnreadFiles,
    /// The earliest place where it may begin, if it doesn't go on behind the last one.
    newest_after: Option<u64>,
}

impl Next {
    /// `at_once` is the most that one read takes.
    fn after(previous: Option<&FileFeedPosition>, files: &[ListedFile], has_more: bool, at_once: u64) -> Result<Self> {
        let names = files.iter().map(|listed| listed.file.clone()).collect::<Vec<_>>();
        let turn = match Turn::after(previous, &names, has_more) {
            // The last read gave this file up, and the server still writes to it.
            Err(_) if previous.is_some_and(|last| last.sealed && has_grown(last, files)) => Turn::Lost,
            turn => turn?,
        };
        let lost = turn == Turn::Lost;
        if let Turn::Read { file, segment, is_closed, older_files } = turn {
            let index = files.iter().position(|listed| listed.file == file).ok_or_else(invalid)?;
            let taken = previous.filter(|last| last.segment == segment).map_or(0, |last| last.offset);
            let unread = files[index..].iter().map(|listed| listed.size).sum::<u64>().saturating_sub(taken);
            // Nobody waits for what was written before the first read.
            let most = if previous.is_some() { MOST_BEHIND } else { at_once };
            if unread <= most {
                let left_out = UnreadFiles { older_files, ..UnreadFiles::default() };
                return Ok(Self { index, segment, is_closed, left_out, newest_after: None });
            }
        }
        // Somebody emptied the newest file, and the server hasn't written to it since. Those before it have been read.
        let is_later = |listed: &&ListedFile| {
            previous.and_then(|last| last.began.as_ref()).is_none_or(|began| listed.file.began >= *began)
        };
        let newest = files.iter().enumerate().next_back().filter(|(_, listed)| is_later(listed));
        let (index, _) = newest.ok_or_else(|| CollectionStop::SourceNotReady.error())?;
        let in_same_file = previous.filter(|last| last.file_id == files[index].file.file_id);
        let segment = match previous {
            None => 0,
            Some(last) if in_same_file.is_some() && !last.sealed => last.segment,
            Some(last) => last.segment.checked_add(1).ok_or_else(invalid)?,
        };
        let older_files = previous.is_none() && (has_more || files.len() > 1);
        let left_out = UnreadFiles { lost, older_files, ..UnreadFiles::default() };
        let newest_after = Some(in_same_file.map_or(0, |last| last.offset));
        Ok(Self { index, segment, is_closed: false, left_out, newest_after })
    }
}

fn has_grown(last: &FileFeedPosition, files: &[ListedFile]) -> bool {
    files.last().is_some_and(|listed| listed.file.file_id == last.file_id && listed.size > last.offset)
}

/// Which log it is, and who reads it how far.
pub struct ServerLog<'a> {
    /// Names the server whose log it is.
    pub server: &'a str,
    /// When this run of the server began, in RFC 3339.
    pub epoch: &'a str,
    /// `None` outside of a collector. Then the read has the newest entries.
    pub positions: Option<&'a dyn LogPositions>,
    pub steps: Steps,
}

/// What a read has of a log.
pub struct FollowedLog<Fact> {
    pub range: FileFeedRange,
    /// Each failure under the key of its place.
    pub rows: Vec<(String, Fact)>,
    pub left_out: UnreadFiles,
}

impl ServerLog<'_> {
    pub async fn follow<Own: OwnDeadlock, Fact>(
        &self,
        reader: &mut (impl QueryRead + ?Sized),
        budget: &CollectionBudget,
        fact: impl Fn(Box<LogFailure<Own>>) -> Fact,
    ) -> Result<FollowedLog<Fact>> {
        let access = Access::read(reader, self.steps).await?;
        let (files, has_more) = listed(reader, access, self.steps).await?;
        let feed_id = digest(&json(&("server-log-v1", self.server, access.format.name()))?);
        let previous = match self.positions {
            Some(positions) => positions.go_on(&feed_id).await?,
            None => None,
        };
        let part = part_within(budget.page_bytes);
        let at_once = u64::from(budget.total_bytes / 2).min(PARTS * part);
        let next = Next::after(previous.as_ref(), &files, has_more, at_once)?;
        let goes_on_at = &files[next.index];
        let mut left_out = next.left_out;
        let mut file = ServerFile::new(&mut *reader, access, goes_on_at, part, at_once);
        let from = match next.newest_after {
            None => None,
            Some(after) => {
                let (from, until) = newest_entry(&mut file, access.format, goes_on_at.size, after, at_once).await?;
                left_out.skipped = Some(SkippedEntries { from: None, until });
                Some(from)
            }
        };
        if let (Some(skipped), Some(last)) = (&mut left_out.skipped, &previous) {
            let from = first_skipped(&mut file, last, &files).await?;
            // Somebody can have set the clock of the server back since then.
            skipped.from = from.filter(|from| skipped.until.as_ref().is_none_or(|until| from <= until));
        }
        let section = LogSection {
            file,
            segment: next.segment,
            from,
            file_id: goes_on_at.file.file_id.clone(),
            began: Some(goes_on_at.file.began.clone()),
            epoch: self.epoch.to_owned(),
            is_closed: next.is_closed,
            is_vouched_for: false,
            left_out,
        };
        let budget = CollectionBudget { total_bytes: at_once as u32, ..budget.clone() };
        let defaults = NativeLogLimits::portable_events();
        let records = defaults.records.min(budget.max_snapshot_rows as usize);
        let input_bytes = budget.total_bytes as usize;
        let record_bytes = defaults.record_bytes.min(input_bytes);
        let limits =
            NativeLogLimits { input_bytes, record_bytes, field_bytes: defaults.field_bytes.min(record_bytes), records };
        let decode = |page: &culprit_protocol::own_logs::LogPage<'_>| {
            let page = follow(page, access.format, &fact)?;
            Ok(DecodedPage { rows: page.rows, bytes: page.bytes, left_out: page.left_out })
        };
        let end_of_record = match access.format {
            StructuredFormat::Json => {
                |bytes: &[u8], quoted: &mut bool| StructuredFormat::Json.end_of_record(bytes, quoted)
            }
            StructuredFormat::Csv13 | StructuredFormat::Csv => {
                |bytes: &[u8], quoted: &mut bool| StructuredFormat::Csv.end_of_record(bytes, quoted)
            }
        };
        let read = section.read(previous.as_ref(), &budget, limits, decode, end_of_record).await?;
        let range = FileFeedRange { feed_id, previous, from: read.from, end: read.end };
        Ok(FollowedLog { range, rows: read.rows, left_out: read.left_out })
    }
}

fn moment(beginning: &[u8], format: StructuredFormat) -> Option<UtcInstant> {
    format.began(beginning).and_then(utc)
}

/// To the millisecond, as the server writes it.
fn utc(time: &str) -> Option<UtcInstant> {
    let time = UtcInstant::parse(&qualified_timestamp(time)?).ok()?;
    UtcInstant::from_millis(time.millis()).ok()
}

/// The first entry among the newest ones, and its time.
async fn newest_entry<R: QueryRead + ?Sized>(
    file: &mut ServerFile<'_, R>,
    format: StructuredFormat,
    size: u64,
    after: u64,
    at_once: u64,
) -> Result<(u64, Option<UtcInstant>)> {
    let at = size.saturating_sub(at_once).max(after);
    let bytes = file.bytes(at, (size - at) as usize).await?;
    if at == 0 {
        return Ok((0, moment(&bytes, format)));
    }
    let start = format.first_entry(&bytes).ok_or_else(|| CollectionStop::SourceNotReady.error())?;
    Ok((at + start as u64, moment(&bytes[start..], format)))
}

/// When the first entry was written that no read took. `None` if the file is gone, or if its time has no zone.
async fn first_skipped<R: QueryRead + ?Sized>(
    file: &mut ServerFile<'_, R>,
    last: &FileFeedPosition,
    files: &[ListedFile],
) -> Result<Option<UtcInstant>> {
    let Some(index) = files.iter().position(|listed| listed.file.file_id == last.file_id) else { return Ok(None) };
    let listed = &files[index];
    if last.offset < listed.size {
        let mut there = ServerFile::new(&mut *file.reader, file.access, listed, file.part, 0);
        let beginning = there.fetch(last.offset, BEGINNING.min(listed.size - last.offset)).await?;
        return Ok(moment(&beginning, file.access.format));
    }
    let next = files.get(index + 1).map(|listed| listed.file.began.as_str());
    Ok(next.and_then(utc))
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod log_server;
#[cfg(test)]
mod tests;
