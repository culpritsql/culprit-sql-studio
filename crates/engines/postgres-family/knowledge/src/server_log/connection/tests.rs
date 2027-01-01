use super::super::tests::{NoDeadlock, native};
use super::{
    log_server::{Files, LogServer},
    *,
};
use culprit_model::catalog_key;
use culprit_protocol::text_query::LIST_SEPARATOR;
use serde_json::json;
use std::sync::{Mutex, PoisonError};

const SERVER: &str = "one server";
const STARTED: &str = "2026-11-13T11:00:00Z";

/// An engine has a text of its own for each.
const STEPS: Steps = Steps {
    writes_log: catalog_key!("core.model.capability.pg_stat_statements"),
    lists_log: catalog_key!("collection.read_refused.not_offered"),
    has_function: catalog_key!("collection.read_refused.only_on_primary"),
    reads_log: catalog_key!("collection.read_refused.not_set_up"),
    first_entry: catalog_key!("collection.source_not_ready"),
};

/// What happens to the files of a log between two questions.
type Change = fn(&mut Files);

/// The server with what it was asked.
struct Server {
    log: LogServer,
    asked: Vec<String>,
    /// A connection takes no longer answer.
    page_bytes: usize,
    /// What somebody does to the files after so many statements.
    then: Option<(usize, Change)>,
}

impl Server {
    fn with(files: &[(&str, &str)]) -> Self {
        LogServer::with(files).into()
    }
}

impl From<LogServer> for Server {
    fn from(log: LogServer) -> Self {
        Self { log, asked: Vec::new(), page_bytes: PAGE_BYTES as usize, then: None }
    }
}

impl std::ops::Deref for Server {
    type Target = LogServer;
    fn deref(&self) -> &LogServer {
        &self.log
    }
}

impl std::ops::DerefMut for Server {
    fn deref_mut(&mut self) -> &mut LogServer {
        &mut self.log
    }
}

/// Whether an engine knows this statement, whatever the file and the part are.
fn is_declared(sql: &str) -> bool {
    let shape = |sql: &str| {
        let words = sql.split('\'').enumerate().map(|(at, part)| if at % 2 == 0 { part } else { "" });
        words.collect::<String>().chars().filter(|one| !one.is_ascii_digit()).collect::<String>()
    };
    let beginning = |sql: &str| shape(sql.split(", pg_catalog.encode(pg_catalog.sha256").next().unwrap());
    let known = statements();
    known.iter().any(|known| beginning(known) == beginning(sql))
}

#[async_trait::async_trait]
impl QueryRead for Server {
    async fn query(&mut self, sql: &str, _: usize) -> Result<Vec<Row>> {
        self.asked.push(sql.to_owned());
        if let Some((_, change)) = self.then.take_if(|(after, _)| *after < self.asked.len()) {
            change(&mut self.log.files);
        }
        let rows = self.log.answer(sql)?.unwrap_or_else(|| panic!("nobody asks this: {sql}"));
        let bytes = rows.iter().flatten().filter_map(|(_, value)| value.as_ref()).map(String::len).sum::<usize>();
        if bytes > self.page_bytes {
            return Err(CollectionStop::ByteLimit.error());
        }
        Ok(self.log.rows(sql)?.unwrap())
    }
}

/// Where the collector keeps the positions.
#[derive(Default)]
struct Kept(Mutex<Vec<(String, FileFeedPosition)>>);

#[async_trait::async_trait]
impl LogPositions for Kept {
    async fn go_on(&self, feed_id: &str) -> Result<Option<FileFeedPosition>> {
        let kept = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(kept.iter().rev().find(|(id, _)| id == feed_id).map(|(_, position)| position.clone()))
    }
}

impl Kept {
    async fn read(&self, server: &mut Server) -> Result<FollowedLog<Box<LogFailure<NoDeadlock>>>> {
        let (page_bytes, total_bytes) = (PAGE_BYTES, CAPTURE_BYTES);
        let budget = CollectionBudget { page_bytes, total_bytes, ..CollectionBudget::ordinary_read() };
        self.read_within(server, &budget).await
    }

    async fn read_within(
        &self,
        server: &mut Server,
        budget: &CollectionBudget,
    ) -> Result<FollowedLog<Box<LogFailure<NoDeadlock>>>> {
        server.asked.clear();
        server.page_bytes = budget.page_bytes as usize;
        let log = ServerLog { server: SERVER, epoch: STARTED, positions: Some(self), steps: STEPS };
        let read = log.follow(server, budget, |row| row).await?;
        assert!(server.asked.len() <= MOST_QUERIES as usize, "{:#?}", server.asked);
        assert!(server.asked.iter().all(|asked| is_declared(asked)), "{:#?}", server.asked);
        assert!(read.range.bytes_read().is_some(), "the collector refuses {:?}", read.range);
        let source = culprit_model::StateSourceCoverage::collected("log".into(), read.rows.len() as u32);
        let left_out = Some(read.left_out.clone()).filter(|left_out| !left_out.is_empty());
        let source = source.with_unread_log(left_out.map(culprit_model::coverage::UnreadLog::Files));
        assert!(source.is_valid() && read.range.was_read(&[source], read.rows.len() as u32));
        self.0.lock().unwrap().push((read.range.feed_id.clone(), read.range.end.clone()));
        Ok(read)
    }

    async fn stops(&self, server: &mut Server) -> CollectionStop {
        CollectionStop::from_error(&self.read(server).await.err().expect("it can't go on"))
    }
}

/// An entry of this minute after noon. The server begins each one with its time.
fn entry(minute: u32, code: &str) -> String {
    let mut entry = native(code);
    entry.as_object_mut().unwrap().remove("timestamp");
    format!("{{\"timestamp\":\"2026-11-13 12:{minute:02}:00.000 UTC\",{}\n", &entry.to_string()[1..])
}

/// So many bytes of entries that are no failures, all of this minute.
fn busy(minute: u32, bytes: u64) -> String {
    let one = entry(minute, "00000");
    one.repeat((bytes as usize).div_ceil(one.len()))
}

fn minutes(read: &FollowedLog<Box<LogFailure<NoDeadlock>>>) -> Vec<String> {
    read.rows.iter().map(|(_, row)| row.timestamp[14..16].to_owned()).collect()
}

fn at(minute: u32) -> Option<UtcInstant> {
    Some(UtcInstant::parse(&format!("2026-11-13T12:{minute:02}:00Z")).unwrap())
}

fn skipped(from: Option<UtcInstant>, until: Option<UtcInstant>) -> UnreadFiles {
    UnreadFiles { skipped: Some(SkippedEntries { from, until }), ..UnreadFiles::default() }
}

#[tokio::test]
async fn each_read_has_the_entries_since_the_last_one_and_a_quiet_log_costs_little() {
    let (kept, mut server) = (Kept::default(), Server::with(&[("a.json", &entry(1, "53200"))]));
    assert_eq!(minutes(&kept.read(&mut server).await.unwrap()), ["01"]);
    let quiet = kept.read(&mut server).await.unwrap();
    assert!(quiet.rows.is_empty() && quiet.left_out.is_empty());
    assert_eq!(server.asked.len(), 5, "rights, files, the end of the last read, its checksum and the size");
    server.append("a.json", &format!("{}{}", entry(2, "53200"), entry(3, "53100")));
    // The server hasn't written the rest of it yet.
    server.append("a.json", &entry(4, "53200")[..30]);
    assert_eq!(minutes(&kept.read(&mut server).await.unwrap()), ["02", "03"]);
    server.append("a.json", &entry(4, "53200")[30..]);
    assert_eq!(minutes(&kept.read(&mut server).await.unwrap()), ["04"]);
}

#[tokio::test]
async fn a_rotated_log_is_read_to_its_end_before_the_next_file() {
    let (kept, mut server) = (Kept::default(), Server::with(&[("it's old.json", &entry(1, "53200"))]));
    kept.read(&mut server).await.unwrap();
    server.append("it's old.json", &entry(2, "53200"));
    server.append("server.log", "the server writes this one for people");
    server.append("new.json", &entry(3, "53200"));
    assert_eq!(minutes(&kept.read(&mut server).await.unwrap()), ["02"]);
    let next = kept.read(&mut server).await.unwrap();
    assert_eq!((minutes(&next), next.range.end.segment), (vec!["03".to_owned()], 1));
    assert!(next.left_out.is_empty());
}

#[tokio::test]
async fn the_first_read_has_the_newest_entries_and_says_from_when_on() {
    let log = format!("{}{}{}", entry(1, "53200"), busy(2, AT_ONCE), entry(3, "53200"));
    let mut server = Server::with(&[("old.json", &entry(0, "53200")), ("new.json", &log)]);
    let read = Kept::default().read(&mut server).await.unwrap();
    assert_eq!(minutes(&read), ["03"]);
    assert_eq!(read.left_out, UnreadFiles { older_files: true, ..skipped(None, at(2)) });
    assert!(read.range.bytes_read().unwrap() <= AT_ONCE, "it's honest about how much it read");
    // All of a short log is read.
    let read = Kept::default().read(&mut Server::with(&[("a.json", &entry(1, "53200"))])).await.unwrap();
    assert!(read.left_out.is_empty() && read.range.from.is_none());
}

/// How many bytes the function was asked for, without the checksums, which stay on the server.
fn sent(server: &Server) -> u64 {
    let parts = server.asked.iter().filter(|sql| sql.ends_with("AS part"));
    let count = |sql: &String| {
        let arguments = sql.split_once("::pg_catalog.int8, ").unwrap().1;
        arguments.split_once("::pg_catalog.int4)").unwrap().0.parse::<u64>().unwrap()
    };
    parts.map(count).sum()
}

#[tokio::test]
async fn a_read_takes_no_more_of_the_log_than_its_budget() {
    let total_bytes = 64 * 1024;
    let budget = CollectionBudget { total_bytes, ..CollectionBudget::ordinary_read() };
    let log = format!("{}{}", busy(1, 1024 * 1024), entry(2, "53200"));
    let (kept, mut server) = (Kept::default(), Server::with(&[("a.json", &log)]));
    let read = kept.read_within(&mut server, &budget).await.unwrap();
    assert_eq!((minutes(&read), &read.left_out), (vec!["02".to_owned()], &skipped(None, at(1))));
    assert!(sent(&server) <= u64::from(total_bytes / 2), "{}", sent(&server));
    server.append("a.json", &format!("{}{}", busy(3, MOST_BEHIND + 1), entry(4, "53200")));
    assert_eq!(minutes(&kept.read_within(&mut server, &budget).await.unwrap()), ["04"]);
    // The end of the last read, twice, and the beginning of what it skips come on top.
    assert!(sent(&server) <= u64::from(total_bytes / 2) + 2 * 512 + BEGINNING, "{}", sent(&server));
}

#[tokio::test]
async fn a_schedule_with_room_for_short_answers_only_reads_less_at_once() {
    let page_bytes = 64 * 1024;
    let budget = CollectionBudget { page_bytes, total_bytes: CAPTURE_BYTES, ..CollectionBudget::ordinary_read() };
    let (kept, mut server) = (Kept::default(), Server::with(&[("a.json", &busy(1, 1024 * 1024))]));
    server.append("a.json", &entry(2, "53200"));
    let read = kept.read_within(&mut server, &budget).await.unwrap();
    assert_eq!((minutes(&read), &read.left_out), (vec!["02".to_owned()], &skipped(None, at(1))));
    let bytes = read.range.bytes_read().unwrap();
    assert!((100 * 1024..=4 * u64::from(page_bytes)).contains(&bytes), "{bytes}");
    // No more than fits, and not much less.
    for page_bytes in [1024, 64 * 1024, PAGE_BYTES] {
        let part = part_within(page_bytes);
        let answer = |bytes: u64| bytes.div_ceil(3) * 4 + bytes.div_ceil(57);
        assert!(answer(part) <= u64::from(page_bytes) && (part == PART || answer(part + 60) > u64::from(page_bytes)));
    }
    assert_eq!(part_within(PAGE_BYTES), PART);
    assert!(part_within(PAGE_BYTES / 2) < PART, "a connection holds no more than it needs for one");
}

#[tokio::test]
async fn a_log_that_grows_faster_than_a_read_goes_on_at_its_newest_entries() {
    let (kept, mut server) = (Kept::default(), Server::with(&[("a.json", &entry(1, "53200"))]));
    kept.read(&mut server).await.unwrap();
    // A little more than a read takes is made up for.
    server.append("a.json", &format!("{}{}", busy(2, MOST_BEHIND - AT_ONCE), entry(3, "53200")));
    let mut read = kept.read(&mut server).await.unwrap();
    while read.rows.is_empty() {
        assert!(read.left_out.is_empty());
        read = kept.read(&mut server).await.unwrap();
    }
    assert_eq!(minutes(&read), ["03"]);
    server.append("a.json", &format!("{}{}", entry(4, "53200"), busy(5, MOST_BEHIND)));
    server.append("a.json", &format!("{}{}", busy(6, AT_ONCE), entry(7, "53100")));
    let read = kept.read(&mut server).await.unwrap();
    assert_eq!((minutes(&read), &read.left_out), (vec!["07".to_owned()], &skipped(at(4), at(6))));
    assert_eq!(read.range.end.segment, 0, "it's the same file");
    // Over two files too, and then the older one isn't read to its end.
    server.append("a.json", &format!("{}{}", entry(8, "53200"), busy(9, MOST_BEHIND)));
    server.append("b.json", &entry(10, "53200"));
    let read = kept.read(&mut server).await.unwrap();
    assert_eq!((minutes(&read), &read.left_out), (vec!["10".to_owned()], &skipped(at(8), at(10))));
    assert_eq!((read.range.from, read.range.end.segment), (Some(0), 1));
}

#[tokio::test]
async fn the_dearest_read_asks_as_often_as_an_engine_declares() {
    let (kept, mut server) = (Kept::default(), Server::with(&[("a.json", &entry(1, "53200"))]));
    kept.read(&mut server).await.unwrap();
    server.append("a.json", &busy(2, MOST_BEHIND));
    // The newest part has the end of an entry, a short one, and one that the server still writes.
    let short = "{\"timestamp\":\"2026-11-13 12:03:00.000 UTC\",\"error_severity\":\"LOG\",\"state_code\":\"00000\"}\n";
    let newest = format!("its end\n{short}{{\"timestamp\":\"2026-11-13 12:04:00.000 UTC\",\"message\":\"");
    server.append("a.json", &format!("{newest}{}", "x".repeat(AT_ONCE as usize - newest.len())));
    let read = kept.read(&mut server).await.unwrap();
    assert_eq!(
        (read.range.bytes_read(), &read.left_out.skipped),
        (Some(short.len() as u64), &skipped(at(2), at(3)).skipped)
    );
    assert_eq!(server.asked.len(), MOST_QUERIES as usize, "{:#?}", server.asked);
}

#[tokio::test]
async fn a_log_that_somebody_cut_or_deleted_goes_on_and_says_that_something_is_lost() {
    // The name stays, as with `log_truncate_on_rotation`.
    let cut: fn(&mut Files) = |files| files[0].1 = entry(5, "53200").into_bytes();
    let deleted: fn(&mut Files) = |files| *files = vec![("b.json".into(), entry(5, "53200").into_bytes())];
    for change in [cut, deleted] {
        let mut server = Server::with(&[("a.json", &format!("{}{}", entry(1, "53200"), entry(2, "53200")))]);
        let kept = Kept::default();
        kept.read(&mut server).await.unwrap();
        change(&mut server.files);
        let read = kept.read(&mut server).await.unwrap();
        assert_eq!(minutes(&read), ["05"]);
        assert_eq!(read.left_out, UnreadFiles { lost: true, ..skipped(None, at(5)) });
        let name = server.files[0].0.clone();
        server.append(&name, &entry(6, "53200"));
        assert_eq!(minutes(&kept.read(&mut server).await.unwrap()), ["06"]);
    }
}

#[tokio::test]
async fn nobody_reads_an_older_file_again_while_the_one_that_somebody_emptied_has_no_entry() {
    let mut server = Server::with(&[("a.json", &entry(1, "53200")), ("b.json", &entry(2, "53200"))]);
    let kept = Kept::default();
    assert_eq!(minutes(&kept.read(&mut server).await.unwrap()), ["02"]);
    server.files[1].1.clear();
    assert_eq!(kept.stops(&mut server).await, CollectionStop::SourceNotReady);
    server.append("b.json", &entry(5, "53200"));
    let read = kept.read(&mut server).await.unwrap();
    assert_eq!((minutes(&read), read.left_out.lost), (vec!["05".to_owned()], true));
}

/// Somebody has just switched the log for programs on. That's no fault, and the next read has the entry. A file with something
/// else in it is one.
#[tokio::test]
async fn a_log_without_an_entry_yet_is_waited_for_and_one_that_nobody_can_read_is_a_fault() {
    for files in [&[][..], &[("a.json", "")], &[("a.json", ""), ("b.json", "")]] {
        let (kept, mut server) = (Kept::default(), Server::with(files));
        let error = kept.read(&mut server).await.err().unwrap();
        let waits = SourceRefusal::not_set_up("jsonlog", STEPS.first_entry);
        assert_eq!(error.diagnostic().unwrap().not_set_up(), Some(&waits), "{files:?}");
        server.append("b.json", &entry(1, "53200"));
        assert_eq!(minutes(&kept.read(&mut server).await.unwrap()), ["01"], "{files:?}");
    }
    let mut server = Server::with(&[("a.json", "something else\n"), ("b.json", "")]);
    assert_eq!(Kept::default().stops(&mut server).await, CollectionStop::SourceUnavailable);
}

#[tokio::test]
async fn an_entry_longer_than_a_read_hides_nothing_behind_it() {
    let (kept, mut server) = (Kept::default(), Server::with(&[("a.json", &entry(1, "53200"))]));
    kept.read(&mut server).await.unwrap();
    let long = entry(2, "53200").replace("SELECT", &"SELECT ".repeat(AT_ONCE as usize / 7 + 1));
    server.append("a.json", &long);
    server.append("a.json", &entry(3, "53200"));
    let mut read = Vec::new();
    for _ in 0..3 {
        if let Ok(next) = kept.read(&mut server).await {
            read.extend(minutes(&next));
        }
        server.append("a.json", &entry(4, "53100"));
    }
    assert!(read.contains(&"03".to_owned()) || read.contains(&"04".to_owned()), "{read:?}");
}

#[tokio::test]
async fn a_file_that_changes_while_it_is_read_gives_nothing() {
    // After the rights and the files, the read asks for the part, its checksum and the size.
    for after in [2, 3, 4] {
        let (kept, mut server) = (Kept::default(), Server::with(&[("a.json", &entry(1, "53200"))]));
        kept.read(&mut server).await.unwrap();
        server.append("a.json", &entry(2, "53200"));
        let before = server.files.clone();
        server.then = Some((after, |files| files[0].1 = entry(3, "53200")[..40].into()));
        assert_eq!(kept.stops(&mut server).await, CollectionStop::SourceChanged, "{after}");
        server.files = before;
        assert_eq!(minutes(&kept.read(&mut server).await.unwrap()), ["02"], "the position stayed where it was");
    }
}

#[tokio::test]
async fn a_server_that_keeps_no_log_for_programs_or_hides_it_says_what_to_do() {
    let refusal = |log: LogServer| async move {
        let mut server = Server::from(log);
        let error = Kept::default().read(&mut server).await.err().unwrap();
        assert_eq!(server.asked.len(), 1, "nothing else is asked");
        error.diagnostic().unwrap().refusal.clone().unwrap()
    };
    let server = || LogServer::with(&[("a.json", &entry(1, "53200"))]);
    for off in [LogServer { destinations: "stderr", ..server() }, LogServer { writes_files: false, ..server() }] {
        assert_eq!(refusal(off).await, SourceRefusal::not_set_up("log_destination", STEPS.writes_log));
    }
    let lists = SourceRefusal::not_set_up("pg_monitor", STEPS.lists_log);
    assert_eq!(refusal(LogServer { lists: false, ..server() }).await, lists);
    let reads = SourceRefusal::not_set_up(READS_LOG[0].right, STEPS.reads_log);
    assert_eq!(refusal(LogServer { reads_log: false, ..server() }).await, reads);
    let nothing = LogServer { has_function: false, reads_log: false, ..server() };
    assert_eq!(refusal(nothing).await, SourceRefusal::not_set_up("culprit.read_log", STEPS.has_function));
    assert!(!serde_json::to_string(&reads).unwrap().contains("pg_read_binary_file"), "we never ask for that one");
}

#[test]
fn a_login_that_may_read_every_file_needs_no_function_of_ours() {
    let native = Access { format: StructuredFormat::Csv, function: Function::Native };
    assert_eq!(
        native.part_sql("it's.csv", 5, 7),
        "SELECT pg_catalog.encode(pg_catalog.pg_read_binary_file(pg_catalog.current_setting('log_directory') || '/' || \
         'it''s.csv', 5, 7, true), 'base64') AS part"
    );
    let ours = Access { function: Function::Ours, ..native };
    assert_eq!(
        ours.part_sql("a.csv", 5, 7),
        "SELECT pg_catalog.encode(culprit.read_log('a.csv'::pg_catalog.text, 5::pg_catalog.int8, 7::pg_catalog.int4), \
         'base64') AS part"
    );
    assert!(!ACCESS_SQL.contains(LIST_SEPARATOR));
}

#[tokio::test]
async fn both_formats_have_positions_of_their_own() {
    let (kept, mut server) = (Kept::default(), Server::with(&[("a.json", &entry(1, "53200"))]));
    let json = kept.read(&mut server).await.unwrap().range.feed_id;
    let mut line = native("53200");
    line["timestamp"] = json!("2026-11-13 12:09:00.000 UTC");
    server.append("a.csv", &format!("{}\n", super::super::tests::csv_record(&line)));
    server.destinations = "csvlog";
    let read = kept.read(&mut server).await.unwrap();
    assert_eq!(minutes(&read), ["09"]);
    assert_ne!(read.range.feed_id, json);
    // If the server writes both, the second one would only repeat the first.
    server.destinations = "csvlog,jsonlog";
    assert_eq!(kept.read(&mut server).await.unwrap().range.feed_id, json);
}

/// What an application wrote into a table, line by line as a log has it.
const STORED: &str = "4111 1111 1111 1111";

/// A line as the CSV log has it, with a customer's value wherever it has room for a text. Nothing in it is in quotes.
fn stored_line(minute: u32) -> String {
    let mut fields = vec![STORED; StructuredFormat::Csv.columns().len()];
    let time = format!("2026-11-13 12:{minute:02}:00.000 UTC");
    fields[0] = &time;
    for (index, number) in [(3, "539"), (5, "6915c000.21b"), (6, "7"), (8, "2026-11-13 11:30:00 UTC"), (9, "4/42")] {
        fields[index] = number;
    }
    fields[10..13].copy_from_slice(&["838", "ERROR", "53200"]);
    (fields[17], fields[20], fields[24], fields[25]) = ("", "", "", "");
    fields.join(",")
}

/// An entry of the CSV log with this message and this statement, as the server writes them.
fn csv_entry(minute: u32, code: &str, message: &str, statement: &str) -> String {
    let mut entry = native(code);
    entry["timestamp"] = json!(format!("2026-11-13 12:{minute:02}:00.000 UTC"));
    (entry["message"], entry["statement"]) = (json!(message), json!(statement));
    format!("{}\n", super::super::tests::csv_record(&entry))
}

#[test]
fn a_read_that_begins_within_a_value_finds_the_next_entry_and_never_a_line_of_the_value() {
    let line = stored_line(1);
    assert_eq!(
        super::super::parse(line.as_bytes(), StructuredFormat::Csv, NativeLogLimits::default()).unwrap().records.len(),
        1,
        "it looks like an entry"
    );
    let (first, quoted) =
        (line.split_inclusive(',').take(13).collect::<String>(), csv_entry(1, "53200", STORED, STORED));
    let values = [
        format!("{STORED}\n{line}\n{line}\n{line}\n"),
        format!("{STORED}\n{quoted}{quoted}{quoted}"),
        // It ends where a message would begin, and the next value goes on with what follows a message.
        format!("{STORED}\n{first}"),
        format!(",{STORED},,,,,,,,,,,\n{line}\n{first}"),
        format!("\n{line}\n"),
        format!("\"\",\"\n\"{first}\"\"\n{first}\""),
        String::new(),
        "\"items\" is not a sequence".into(),
    ];
    for message in &values {
        for statement in &values {
            let entries = [(2, message), (3, statement), (4, message)];
            let entries = entries.map(|(minute, text)| csv_entry(minute, "53200", text, statement));
            let log = format!("{}{}", entries.concat(), csv_entry(5, "53100", "no space left", "SELECT 1"));
            let starts = [entries[0].len(), entries[0].len() + entries[1].len(), entries.concat().len()];
            for at in 0..starts[2] {
                let found = StructuredFormat::Csv.first_entry(&log.as_bytes()[at..]).map(|start| at + start);
                let next = starts.iter().copied().find(|start| *start > at);
                assert_eq!(found, next, "from {at} on in {log}");
            }
        }
    }
}

#[test]
fn a_line_is_an_entry_only_if_the_quotes_are_around_its_message() {
    let is_entry = |quoted: &str| {
        let value = |name: &&str| match *name {
            "timestamp" => "2026-11-13 12:01:00.000 UTC",
            name if name == quoted => "\"text\"",
            _ => "text",
        };
        let values = StructuredFormat::Csv.columns().iter().map(value).collect::<Vec<_>>();
        super::super::csv::is_entry(format!("{}\n", values.join(",")).as_bytes(), StructuredFormat::Csv)
    };
    assert!(is_entry("message"));
    for other in ["user", "statement", "no column"] {
        assert!(!is_entry(other), "{other}");
    }
}

#[tokio::test]
async fn nothing_of_a_value_is_shown_when_a_read_of_a_csv_log_begins_within_it() {
    let (kept, mut server) = (Kept::default(), Server::with(&[("a.csv", &csv_entry(1, "53200", "first", "SELECT 1"))]));
    server.destinations = "csvlog";
    kept.read(&mut server).await.unwrap();
    // The newest 4 MiB begin somewhere in this value.
    let line = format!("{}\n", stored_line(3));
    let stored = line.repeat(MOST_BEHIND as usize / line.len() + 1);
    server.append(
        "a.csv",
        &csv_entry(2, "53200", "a value is too long", &format!("INSERT INTO logs VALUES ('{stored}')")),
    );
    server.append("a.csv", &csv_entry(4, "53100", "no space left", "SELECT 1"));
    let read = kept.read(&mut server).await.unwrap();
    assert_eq!((minutes(&read), &read.left_out), (vec!["04".to_owned()], &skipped(at(2), at(4))));
    assert!(!format!("{:?}{:?}", read.rows, read.range).contains(STORED));
}

#[tokio::test]
async fn a_server_whose_clock_was_set_back_says_only_until_when_entries_are_missing() {
    let (kept, mut server) = (Kept::default(), Server::with(&[("a.json", &entry(30, "53200"))]));
    kept.read(&mut server).await.unwrap();
    server.append("a.json", &format!("{}{}", entry(31, "53200"), busy(5, MOST_BEHIND)));
    let read = kept.read(&mut server).await.unwrap();
    assert_eq!(read.left_out, skipped(None, at(5)));
    // Both in the same moment is still an order.
    server.append("a.json", &format!("{}{}", entry(6, "53200"), busy(6, MOST_BEHIND)));
    assert_eq!(kept.read(&mut server).await.unwrap().left_out, skipped(at(6), at(6)));
}

fn listed(began: &str, size: u64) -> ListedFile {
    let file = LogFile { began: began.into(), name: format!("{began}.json"), file_id: digest(began.as_bytes()) };
    ListedFile { file, size }
}

#[test]
fn what_a_read_took_of_a_file_is_no_longer_unread_and_says_nothing_about_the_next_file() {
    let ended = |offset, sealed| {
        let (file_id, anchor) = (digest(b"1"), digest(b"before it"));
        FileFeedPosition { segment: 3, file_id, offset, anchor, sealed, began: Some("1".into()) }
    };
    let newest_after = |last: &FileFeedPosition, files: &[ListedFile]| {
        let next = Next::after(Some(last), files, false, AT_ONCE).unwrap();
        (next.index, next.segment, next.newest_after)
    };
    let most = MOST_BEHIND;
    for taken in [10, 5 * most] {
        // In the same file only what came since then is unread.
        assert_eq!(newest_after(&ended(taken, false), &[listed("1", taken + most)]), (0, 3, None));
        assert_eq!(newest_after(&ended(taken, false), &[listed("1", taken + most + 1)]), (0, 3, Some(taken)));
        // Nobody has read anything of the next one.
        let files = |size| [listed("1", taken), listed("2", size)];
        assert_eq!(newest_after(&ended(taken, true), &files(most)), (1, 4, None));
        assert_eq!(newest_after(&ended(taken, true), &files(most + 1)), (1, 4, Some(0)));
    }
}

#[test]
fn a_read_goes_on_in_a_file_that_the_last_one_gave_up_once_the_server_wrote_more() {
    let gave_up = |began: &str| {
        let (file_id, anchor) = (digest(began.as_bytes()), digest(b"before it"));
        FileFeedPosition { segment: 3, file_id, offset: 10, anchor, sealed: true, began: Some(began.into()) }
    };
    let next = |last: &FileFeedPosition, files: &[ListedFile]| Next::after(Some(last), files, false, AT_ONCE);
    let lost = UnreadFiles { lost: true, ..UnreadFiles::default() };
    let goes_on = Next { index: 1, segment: 4, is_closed: false, left_out: lost, newest_after: Some(10) };
    assert_eq!(next(&gave_up("2"), &[listed("1", 50), listed("2", 11)]).unwrap(), goes_on);
    // Its end was read, or it isn't the one that the server writes to.
    for files in [&[listed("1", 50), listed("2", 10)][..], &[listed("1", 50)]] {
        let error = next(&gave_up("2"), files).unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceNotReady, "{files:?}");
    }
}

#[test]
fn the_server_is_asked_for_little_of_its_log() {
    let access = Access { format: StructuredFormat::Json, function: Function::Ours };
    assert_eq!(
        access.files_sql(),
        "SELECT f.name, f.size, f.files, pg_catalog.encode(culprit.read_log(f.name::pg_catalog.text, \
         0::pg_catalog.int8, 128::pg_catalog.int4), 'base64') AS beginning FROM (SELECT name, size, pg_catalog.count(*) OVER () AS files FROM pg_catalog.pg_ls_logdir() \
         WHERE pg_catalog.right(name, 5) = '.json' AND pg_catalog.strpos(name, pg_catalog.chr(92)) = 0 \
         ORDER BY modification DESC, name DESC LIMIT 8) AS f"
    );
    // A read that fell behind has the newest entries after at most four others.
    assert_eq!(MOST_BEHIND / AT_ONCE, 4);
    assert_eq!(u64::from(CAPTURE_BYTES / 2), AT_ONCE, "a full read takes what it may");
}

/// The value of a customer in a line that nobody can read.
#[tokio::test]
async fn no_error_and_no_word_has_a_part_of_the_log() {
    const SECRET: &str = "4111 1111 1111 1111";
    let broken = format!("{{\"timestamp\":\"2026-11-13 12:02:00 UTC\",\"message\":\"{SECRET}\n");
    let (kept, mut server) = (Kept::default(), Server::with(&[("a.json", &format!("{}{broken}", entry(1, "53200")))]));
    let read = kept.read(&mut server).await.unwrap();
    assert_eq!(read.left_out.unreadable, 1);
    let said = culprit_model::coverage::UnreadLog::Files(read.left_out.clone()).message("the log").render();
    assert!(!format!("{said}{:?}{:?}", read.range, read.left_out).contains("4111"));
    server.append("a.json", &broken);
    server.then = Some((2, |files| files[0].1.truncate(10)));
    let error = kept.read(&mut server).await.err().unwrap();
    assert!(!format!("{error:?} {error}").contains("4111"));
}

#[test]
fn the_guide_has_the_script_that_creates_the_function_and_the_rights_that_a_gap_names() {
    const GUIDE: &str = include_str!("../../../../../../../docs/collector.md");
    assert!(GUIDE.contains(&format!("```sql\n{SCRIPT}```\n")), "the guide shows another script");
    for right in LISTS_LOG.iter().chain(READS_LOG).flat_map(|right| right.right.split(" + ")) {
        assert!(GUIDE.contains(&format!("GRANT {right}")), "no step of the guide grants {right}");
    }
    assert!(SCRIPT.contains(&format!("bytes > {PART} ")), "one call gives as much as a read asks for");
    assert!(SCRIPT.contains("SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS"));
    let step = |statement: &str| SCRIPT.find(statement).unwrap_or_else(|| panic!("the script has no {statement}"));
    let for_nobody = step("REVOKE EXECUTE ON FUNCTION culprit.read_log(text, bigint, integer) FROM PUBLIC;");
    assert!(for_nobody < step("GRANT EXECUTE ON FUNCTION culprit.read_log(text, bigint, integer) TO culprit_reader;"));
    // The login itself never gets the function of the server that opens every file, and nobody can log in as its owner.
    step("CREATE ROLE culprit_log_owner NOLOGIN;");
    // The script doesn't put the function into a schema of somebody else.
    step("\nCREATE SCHEMA culprit;\n");
    step("ALTER FUNCTION culprit.read_log(text, bigint, integer) OWNER TO culprit_log_owner;");
    let opens_every_file: Vec<_> =
        SCRIPT.lines().filter(|line| line.contains("GRANT") && line.contains("pg_read_")).collect();
    assert!(opens_every_file.iter().all(|line| line.ends_with(" TO culprit_log_owner;")), "{opens_every_file:?}");
}
