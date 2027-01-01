use super::super::tests::{NoDeadlock, native};
use super::*;
use culprit_model::catalog_key;
use culprit_protocol::text_query::LIST_SEPARATOR;
use serde_json::json;
use std::sync::{Mutex, PoisonError};

const SWITCH_ON: CatalogKey<'static> = catalog_key!("core.model.capability.pg_stat_statements");
const SERVER: &str = "one server";
const STARTED: &str = "2026-11-13T11:00:00Z";

/// Each file with its name, in the order in which the server began them.
type Files = Vec<(String, Vec<u8>)>;

/// A server with the files of its log, as far as the statements of this module can see it.
struct Server {
    destinations: &'static str,
    writes_files: bool,
    lists: bool,
    reads_log: bool,
    reads_files: bool,
    /// The list of the server begins with the newest one.
    files: Files,
    asked: Vec<String>,
    /// What somebody does to the files after so many statements.
    then: Option<(usize, fn(&mut Files))>,
}

impl Server {
    fn with(files: &[(&str, &str)]) -> Self {
        let files = files.iter().map(|(name, text)| ((*name).to_owned(), text.as_bytes().to_vec())).collect();
        let (destinations, asked, then) = ("stderr, jsonlog", Vec::new(), None);
        Self { destinations, writes_files: true, lists: true, reads_log: true, reads_files: false, files, asked, then }
    }

    fn append(&mut self, name: &str, text: &str) {
        match self.files.iter_mut().find(|(known, _)| known == name) {
            Some((_, bytes)) => bytes.extend(text.as_bytes()),
            None => self.files.push((name.to_owned(), text.as_bytes().to_vec())),
        }
    }

    /// The function gives what the file has from there on, and nothing behind its end.
    fn part(&self, name: &str, from: u64, count: u64) -> Result<Vec<u8>> {
        assert!(count <= PART, "the function refuses more");
        let file = self.files.iter().find(|(known, _)| known == name);
        let (_, bytes) = file.ok_or_else(|| Error::new(culprit_model::ErrorCode::QueryFailed, "no such log file"))?;
        let from = (from as usize).min(bytes.len());
        Ok(bytes[from..(from + count as usize).min(bytes.len())].to_vec())
    }

    fn answer(&self, sql: &str) -> Result<Vec<Row>> {
        let row = |fields: Vec<(&str, String)>| {
            Row::from_fields(fields.into_iter().map(|(name, value)| (name.to_owned(), Some(value))))
        };
        if sql == ACCESS_SQL {
            let flag = |is: bool| if is { "t".to_owned() } else { "f".to_owned() };
            return Ok(vec![row(vec![
                ("destinations", self.destinations.to_owned()),
                ("writes_files", if self.writes_files { "on".into() } else { "off".into() }),
                ("lists", flag(self.lists)),
                ("reads_log", flag(self.reads_log)),
                ("reads_files", flag(self.reads_files)),
            ])]);
        }
        if sql.contains("OVER ()") {
            let ending = if sql.contains("'.json'") { ".json" } else { ".csv" };
            let of_log = self.files.iter().rev().filter(|(name, _)| name.ends_with(ending)).collect::<Vec<_>>();
            let of_file = |(name, bytes): &&(String, Vec<u8>)| {
                let beginning = lines_of(&STANDARD.encode(&bytes[..bytes.len().min(BEGINNING as usize)]));
                let (size, files) = (bytes.len().to_string(), of_log.len().to_string());
                row(vec![("name", name.clone()), ("size", size), ("files", files), ("beginning", beginning)])
            };
            return Ok(of_log.iter().take(FILES).map(of_file).collect());
        }
        if let Some(name) = sql.strip_prefix("SELECT size FROM pg_catalog.pg_ls_logdir() WHERE name = ") {
            let name = name.trim_matches('\'').replace("''", "'");
            let file = self.files.iter().find(|(known, _)| *known == name);
            return Ok(file.map(|(_, bytes)| row(vec![("size", bytes.len().to_string())])).into_iter().collect());
        }
        let calls = sql.split("culprit.read_log(").skip(1).map(|call| {
            let (name, rest) = call.strip_prefix('\'').unwrap().split_once("', ").unwrap();
            let (from, rest) = rest.split_once(", ").unwrap();
            let count = rest.split_once(')').unwrap().0;
            self.part(&name.replace("''", "'"), from.parse().unwrap(), count.parse().unwrap())
        });
        let parts = calls.collect::<Result<Vec<_>>>()?;
        assert!(!parts.is_empty(), "nobody asks this: {sql}");
        if sql.contains("sha256") {
            let names = (0..parts.len()).map(|index| format!("part_{index}")).collect::<Vec<_>>();
            return Ok(vec![row(names
                .iter()
                .map(String::as_str)
                .zip(parts.iter().map(|part| digest(part)))
                .collect())]);
        }
        Ok(vec![row(vec![("part", lines_of(&STANDARD.encode(&parts[0])))])])
    }
}

/// `encode` breaks its lines.
fn lines_of(text: &str) -> String {
    text.as_bytes().chunks(76).map(|line| std::str::from_utf8(line).unwrap()).collect::<Vec<_>>().join("\n")
}

#[async_trait::async_trait]
impl QueryRead for Server {
    async fn query(&mut self, sql: &str, _: usize) -> Result<Vec<Row>> {
        self.asked.push(sql.to_owned());
        if let Some((_, change)) = self.then.take_if(|(after, _)| *after < self.asked.len()) {
            change(&mut self.files);
        }
        self.answer(sql)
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
        server.asked.clear();
        let log = ServerLog { server: SERVER, epoch: STARTED, positions: Some(self), switch_on: SWITCH_ON };
        let read = log.follow(server, &CollectionBudget::ordinary_read(), |row| row).await?;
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
        server.append(&server.files[0].0.clone(), &entry(6, "53200"));
        assert_eq!(minutes(&kept.read(&mut server).await.unwrap()), ["06"]);
    }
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
    let refusal = |server: Server| async move {
        let mut server = server;
        let error = Kept::default().read(&mut server).await.err().unwrap();
        assert_eq!(server.asked.len(), 1, "nothing else is asked");
        error.diagnostic().unwrap().refusal.clone().unwrap()
    };
    let server = || Server::with(&[("a.json", &entry(1, "53200"))]);
    for off in [Server { destinations: "stderr", ..server() }, Server { writes_files: false, ..server() }] {
        let SourceRefusal::SwitchedOff { setting, .. } = refusal(off).await else { panic!("a setting is off") };
        assert_eq!(setting, "log_destination");
    }
    assert_eq!(refusal(Server { lists: false, ..server() }).await, SourceRefusal::missing_right(LISTS_LOG));
    assert_eq!(refusal(Server { reads_log: false, ..server() }).await, SourceRefusal::missing_right(READS_LOG));
    let named = SourceRefusal::missing_right(READS_LOG);
    assert!(!serde_json::to_string(&named).unwrap().contains("pg_read_binary_file"), "we never ask for that one");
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
        "SELECT pg_catalog.encode(culprit.read_log('a.csv', 5, 7), 'base64') AS part"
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
