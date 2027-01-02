use super::*;
use culprit_model::Error;
use std::{
    pin::pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};

/// A file that somebody else can change while it's read, and the most bytes that were asked for at once.
#[derive(Clone)]
struct Memory {
    bytes: Arc<Mutex<Vec<u8>>>,
    most: Arc<Mutex<usize>>,
}

impl Memory {
    fn with(text: &str) -> Self {
        Self { bytes: Arc::new(Mutex::new(text.into())), most: Arc::default() }
    }

    fn becomes(&self, text: &str) {
        *self.bytes.lock().unwrap() = text.into();
    }
}

#[async_trait]
impl LogBytes for Memory {
    async fn length(&mut self) -> Result<u64> {
        Ok(self.bytes.lock().unwrap().len() as u64)
    }

    async fn bytes(&mut self, from: u64, count: usize) -> Result<Vec<u8>> {
        let mut most = self.most.lock().unwrap();
        *most = count.max(*most);
        let part = self.bytes.lock().unwrap().get(from as usize..from as usize + count).map(<[u8]>::to_vec);
        part.ok_or_else(|| CollectionStop::SourceChanged.error())
    }

    async fn still_has(&mut self, from: u64, read: &[u8]) -> Result<bool> {
        Ok(self.bytes.lock().unwrap().get(from as usize..).is_some_and(|rest| rest.starts_with(read)))
    }
}

const NONE: UnreadFiles =
    UnreadFiles { earlier_run: 0, without_zone: 0, unreadable: 0, lost: false, older_files: false, skipped: None };
const LOST: UnreadFiles = UnreadFiles { lost: true, ..NONE };
const LONG_ENTRY: UnreadFiles = UnreadFiles { unreadable: 1, ..NONE };

fn section(file: &Memory) -> LogSection<Memory> {
    LogSection {
        file: file.clone(),
        segment: 0,
        from: None,
        file_id: digest(b"file"),
        began: None,
        epoch: "2026-01-01T00:00:00Z".into(),
        is_closed: false,
        is_vouched_for: false,
        left_out: NONE,
    }
}

fn closed(file: &Memory) -> LogSection<Memory> {
    LogSection { is_closed: true, ..section(file) }
}

/// What one page takes, and how far the read looks for the end of a long entry.
#[derive(Clone, Copy)]
struct Limits {
    page: usize,
    total: u32,
}
const WIDE: Limits = Limits { page: 1_000, total: 1_000 };

/// A file in memory never waits, so one look at the work is enough.
fn done<T>(work: impl Future<Output = T>) -> T {
    match pin!(work).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(done) => done,
        Poll::Pending => panic!("the read waits for something"),
    }
}

/// Each line is an entry. `meanwhile` happens after the page was read and before the read looks at the file again.
fn read_while(
    section: LogSection<Memory>,
    previous: Option<&FileFeedPosition>,
    limits: Limits,
    meanwhile: impl FnOnce(),
) -> Result<(LogRead<Vec<String>>, bool)> {
    let mut is_last = false;
    let decode = |page: &LogPage<'_>| {
        is_last = page.last;
        let bytes = page.bytes.iter().rposition(|byte| *byte == b'\n').map_or(0, |end| end + 1);
        let rows = std::str::from_utf8(&page.bytes[..bytes]).unwrap().lines().map(str::to_owned).collect();
        meanwhile();
        Ok(DecodedPage { rows, bytes, left_out: NONE })
    };
    let budget = CollectionBudget { total_bytes: limits.total, ..CollectionBudget::default() };
    let native = NativeLogLimits { input_bytes: limits.page, ..NativeLogLimits::default() };
    let line = |bytes: &[u8], _: &mut bool| bytes.iter().position(|byte| *byte == b'\n').map(|end| end + 1);
    let read = done(section.read(previous, &budget, native, decode, line))?;
    Ok((read, is_last))
}

fn read(
    section: LogSection<Memory>,
    previous: Option<&FileFeedPosition>,
    limits: Limits,
) -> Result<LogRead<Vec<String>>> {
    read_while(section, previous, limits, || {}).map(|(read, _)| read)
}

fn why<T>(read: Result<T>) -> CollectionStop {
    let error: Error = read.err().expect("the read has to refuse this");
    CollectionStop::from_error(&error)
}

/// The rows, how far the read came, whether the file is done, and what was left out.
fn told(read: &LogRead<Vec<String>>) -> (Vec<&str>, u64, bool, UnreadFiles) {
    (read.rows.iter().map(String::as_str).collect(), read.end.offset, read.end.sealed, read.left_out.clone())
}

#[test]
fn a_read_takes_whole_entries_and_the_next_one_goes_on_behind_them() {
    let file = Memory::with("one\ntwo\nthr");
    let (first, is_last) = read_while(section(&file), None, WIDE, || {}).unwrap();
    assert_eq!((told(&first), is_last), ((vec!["one", "two"], 8, false, NONE), false));
    file.becomes("one\ntwo\nthree\n");
    let second = read(section(&file), Some(&first.end), WIDE).unwrap();
    assert_eq!(told(&second), (vec!["three"], 14, false, NONE), "the server still writes to this file");
    let nothing_new = read(section(&file), Some(&second.end), WIDE).unwrap();
    assert_eq!((told(&nothing_new), &nothing_new.end), ((vec![], 14, false, NONE), &second.end));
    // The next file has its own beginning.
    let next = LogSection { segment: 1, file_id: digest(b"next"), ..section(&Memory::with("four\n")) };
    assert_eq!(told(&read(next, Some(&second.end), WIDE).unwrap()), (vec!["four"], 5, false, NONE));
}

#[test]
fn a_closed_file_is_done_once_its_last_byte_was_read() {
    let file = Memory::with("one\ntwo\nsix\n");
    let page = Limits { page: 8, ..WIDE };
    let (first, is_last) = read_while(closed(&file), None, page, || {}).unwrap();
    assert_eq!((told(&first), is_last), ((vec!["one", "two"], 8, false, NONE), false), "the page isn't the end");
    let (rest, is_last) = read_while(closed(&file), Some(&first.end), page, || {}).unwrap();
    assert_eq!((told(&rest), is_last), ((vec!["six"], 12, true, NONE), true));
    let (cut_off, is_last) = read_while(closed(&Memory::with("one\ntw")), None, WIDE, || {}).unwrap();
    assert_eq!((told(&cut_off), is_last), ((vec!["one"], 4, false, NONE), true));
}

#[test]
fn a_file_that_is_not_the_one_of_the_last_read_is_lost_or_refused() {
    let file = Memory::with("one\ntwo\n");
    let last = read(section(&file), None, WIDE).unwrap().end;
    let other = LogSection { file_id: digest(b"another file"), ..section(&file) };
    let shorter = section(&Memory::with("one\n"));
    let rewritten = section(&Memory::with("one\nsix\nten\n"));
    for now in [other, shorter, rewritten] {
        let vouched_for = LogSection { file: now.file.clone(), file_id: now.file_id.clone(), ..section(&file) };
        let lost = read(now, Some(&last), WIDE).unwrap();
        assert_eq!((told(&lost), &lost.end.file_id), ((vec![], 8, true, LOST), &last.file_id));
        let refused = read(LogSection { is_vouched_for: true, ..vouched_for }, Some(&last), WIDE);
        assert_eq!(why(refused), CollectionStop::SourceChanged);
    }
}

#[test]
fn a_position_knows_its_file_by_the_512_bytes_before_it() {
    let text = format!("{}\n{}\n", "a".repeat(600), "b".repeat(511));
    let end = read(section(&Memory::with(&text)), None, Limits { page: 2_000, ..WIDE }).unwrap().end;
    assert_eq!(end.anchor, digest(&text.as_bytes()[text.len() - 512..]));
    let short = read(section(&Memory::with("one\n")), None, WIDE).unwrap().end;
    assert_eq!(short.anchor, digest(b"one\n"));
}

#[test]
fn a_read_can_go_on_further_down_and_says_where() {
    let file = Memory::with("one\ntwo\nsix\n");
    let last = read(section(&file), None, Limits { page: 4, ..WIDE }).unwrap().end;
    assert_eq!(last.offset, 4);
    let left_out = UnreadFiles { older_files: true, ..NONE };
    let skipping = LogSection { from: Some(8), left_out: left_out.clone(), ..section(&file) };
    let after = read(skipping, Some(&last), WIDE).unwrap();
    assert_eq!((told(&after), after.from), ((vec!["six"], 12, false, left_out), Some(8)));
    let behind_the_end = LogSection { from: Some(13), ..section(&file) };
    assert_eq!(why(read(behind_the_end, Some(&last), WIDE)), CollectionStop::SourceChanged);
}

#[test]
fn an_entry_that_is_longer_than_a_page_hides_nothing_behind_it() {
    let small = Limits { page: 8, total: 100 };
    let file = Memory::with("a very long entry\nnext\n");
    let long = read(section(&file), None, small).unwrap();
    assert_eq!(told(&long), (vec![], 18, false, LONG_ENTRY));
    assert_eq!(told(&read(section(&file), Some(&long.end), small).unwrap()), (vec!["next"], 23, false, NONE));
    // It's the last one. The server can still write its end, unless the file is closed.
    let open = Memory::with("one\na very long entry");
    let one = read(section(&open), None, small).unwrap().end;
    assert_eq!(one.offset, 4);
    assert_eq!(why(read(section(&open), Some(&one), small)), CollectionStop::SourceNotReady);
    assert_eq!(told(&read(closed(&open), Some(&one), small).unwrap()), (vec![], 21, true, LONG_ENTRY));
    // All of the rest fits into a page, and it has no whole entry.
    let rest = Memory::with("tail");
    assert_eq!(why(read(section(&rest), None, small)), CollectionStop::SourceNotReady);
    assert_eq!(why(read(closed(&rest), None, small)), CollectionStop::InvalidPage);
}

#[test]
fn an_entry_without_an_end_in_reach_ends_the_read_of_its_file() {
    let small = Limits { page: 8, total: 16 };
    let file = Memory::with("one\nan entry with no end in reach\n");
    let one = read(closed(&file), None, Limits { page: 4, ..small }).unwrap().end;
    assert_eq!(told(&read(closed(&file), Some(&one), small).unwrap()), (vec![], 4, true, LOST));
    let vouched_for = LogSection { is_vouched_for: true, ..closed(&file) };
    assert_eq!(why(read(vouched_for, Some(&one), small)), CollectionStop::ByteLimit);
}

#[test]
fn the_end_of_a_long_entry_is_searched_part_by_part() {
    let file = Memory::with(&format!("{}\nnext\n", "a".repeat(600 * 1024)));
    let long = read(section(&file), None, Limits { page: 8, total: 1024 * 1024 }).unwrap();
    assert_eq!(told(&long), (vec![], 600 * 1024 + 1, false, LONG_ENTRY));
    assert_eq!(*file.most.lock().unwrap(), 256 * 1024);
}

#[test]
fn a_file_that_changes_during_the_read_gives_no_entry() {
    let file = Memory::with("one\ntwo\nthr");
    let first = read(section(&file), None, Limits { page: 4, ..WIDE }).unwrap().end;
    let cases = [
        ("its entries are others", None, false, "one\nsix\nthr"),
        ("the bytes before the last position are others", Some(&first), false, "ten\ntwo\nthr"),
        ("it's shorter", None, false, "one\ntwo\n"),
        ("nobody was to write to it any more", None, true, "one\ntwo\nthree\n"),
    ];
    for (what, previous, is_closed, then) in cases {
        file.becomes("one\ntwo\nthr");
        let section = LogSection { is_closed, ..section(&file) };
        let read = read_while(section, previous, WIDE, || file.becomes(then));
        assert_eq!(why(read), CollectionStop::SourceChanged, "{what}");
    }
    file.becomes("one\ntwo\nthr");
    let (grown, _) = read_while(section(&file), None, WIDE, || file.becomes("one\ntwo\nthree\n")).unwrap();
    assert_eq!(told(&grown), (vec!["one", "two"], 8, false, NONE), "the next read brings the third one");
    // The last read ended with the file, and the server wrote to it again.
    let done = FileFeedPosition { sealed: true, ..first };
    assert_eq!(why(read(section(&file), Some(&done), WIDE)), CollectionStop::SourceChanged);
}

fn file(began: &str) -> LogFile {
    LogFile { began: began.into(), name: format!("{began}.json"), file_id: digest(began.as_bytes()) }
}

fn position(began: &str, sealed: bool) -> FileFeedPosition {
    let (file_id, anchor) = (digest(began.as_bytes()), digest(b"before it"));
    FileFeedPosition { segment: 3, file_id, offset: 10, anchor, sealed, began: Some(began.into()) }
}

#[test]
fn the_first_read_of_a_log_takes_its_newest_file() {
    let goes_on = |files: &[LogFile], has_more| Turn::after(None, files, has_more);
    let newest = |older_files| Turn::Read { file: file("2"), segment: 0, is_closed: false, older_files };
    assert_eq!(goes_on(&[file("2")], false).unwrap(), newest(false));
    assert_eq!(goes_on(&[file("2")], true).unwrap(), newest(true));
    assert_eq!(goes_on(&[file("1"), file("2")], false).unwrap(), newest(true));
    assert_eq!(why(goes_on(&[], false)), CollectionStop::SourceUnavailable);
}

#[test]
fn a_read_goes_on_in_its_file_until_that_is_done_and_then_in_the_next_one() {
    let files = [file("2"), file("4"), file("6")];
    let goes_on = |began: &str, sealed| Turn::after(Some(&position(began, sealed)), &files, true);
    let turn = |began: &str, segment, is_closed, older_files| Turn::Read {
        file: file(began),
        segment,
        is_closed,
        older_files,
    };
    assert_eq!(goes_on("4", false).unwrap(), turn("4", 3, true, false));
    assert_eq!(goes_on("6", false).unwrap(), turn("6", 3, false, false));
    assert_eq!(goes_on("2", true).unwrap(), turn("4", 4, true, false));
    assert_eq!(goes_on("4", true).unwrap(), turn("6", 4, false, false));
    assert_eq!(why(goes_on("6", true)), CollectionStop::SourceNotReady, "the server hasn't begun the next one");
    // The file is gone. If it was done, the first one that the server began after it is next.
    assert_eq!(goes_on("3", false).unwrap(), Turn::Lost);
    assert_eq!(goes_on("3", true).unwrap(), turn("4", 4, true, true));
    let unknown = FileFeedPosition { began: None, ..position("3", true) };
    let newest = Turn::after(Some(&unknown), &files, false).unwrap();
    assert_eq!(newest, turn("6", 4, false, false), "nobody knows when that file began");
}
