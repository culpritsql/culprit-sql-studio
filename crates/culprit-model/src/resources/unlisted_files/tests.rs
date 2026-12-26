use super::*;
use crate::{
    FileKind,
    resources::{FileIoContext, FileScope, FileSize, FileSizeLimit, FileWriteOperation, IoAccounting},
};

/// A file that was read 10 times and written twice, and whose reads took `read_ms`.
fn file(name: &str, read_ms: f64) -> FileIo {
    FileIo {
        name: name.into(),
        kind: FileKind::Data,
        context: FileIoContext::STORAGE,
        database: Some("shop".into()),
        reads: 10.0,
        read_ms: Some(read_ms),
        queued_read_ms: Some(Counter::new(3)),
        read_bytes: Some(800.0),
        writes: 2.0,
        write_ms: Some(1.0),
        queued_write_ms: Some(Counter::new(5)),
        write_bytes: Some(160.0),
        logical_size: Some(FileSize::NotApplicable),
        maximum_size: Some(FileSizeLimit::Unlimited),
        scope: Some(FileScope::Database),
        stats_reset: None,
        write_operation: Some(FileWriteOperation::Write),
    }
}

/// `count` slow files, which take every place in the list.
fn slow(count: usize) -> impl Iterator<Item = FileIo> {
    (0..count).map(|at| file(&format!("slow-{at:02}"), 1_000.0))
}

fn kept(files: impl IntoIterator<Item = FileIo>) -> Pressure {
    let mut pressure = Pressure::default();
    pressure.keep_files(files.into_iter().collect());
    pressure
}

#[test]
fn a_scan_lists_the_files_that_took_longest_and_adds_the_others_up() {
    let few = kept(slow(23).chain([file("quick", 7.0)]));
    assert_eq!((few.files.len(), few.unlisted_files.len()), (24, 0));
    assert_eq!((few.measured_files().count(), few.file_count()), (24, 24));

    let many = kept([file("quick-a", 7.0), file("quick-b", 8.0)].into_iter().chain(slow(24)));
    assert!(many.files.iter().all(|file| file.name.starts_with("slow")));
    let [others] = many.unlisted_files.as_slice() else { panic!("{:?}", many.unlisted_files) };
    let total = FileIo {
        name: String::new(),
        reads: 20.0,
        read_ms: Some(15.0),
        queued_read_ms: Some(Counter::new(6)),
        read_bytes: Some(1_600.0),
        writes: 4.0,
        write_ms: Some(2.0),
        queued_write_ms: Some(Counter::new(10)),
        write_bytes: Some(320.0),
        logical_size: None,
        maximum_size: None,
        ..file("", 0.0)
    };
    assert_eq!(others, &UnlistedFiles { files: 2, total });
    assert_eq!((many.measured_files().count(), many.file_count()), (25, 26));
    assert_eq!(many.measured_files().map(|file| file.reads).sum::<f64>(), 260.0);
}

#[test]
fn writes_count_as_much_as_reads_and_a_tie_goes_by_name() {
    let written = FileIo { write_ms: Some(5_000.0), ..file("written", 0.0) };
    let (first, second) = (file("a", 9.0), FileIo { database: Some("other".into()), ..file("z", 9.0) });
    let names = |files: Vec<FileIo>| kept(files).files.into_iter().map(|file| file.name).collect::<Vec<_>>();
    assert_eq!(names(vec![file("b", 9.0), first, written, second]), ["written", "z", "a", "b"]);
}

/// The total of files that count different things would be a number without a meaning.
#[test]
fn only_files_of_one_population_are_added_up() {
    let first = file("a", 1.0);
    assert!(first.same_population(&file("b", 2.0)));
    let others = [
        FileIo { kind: FileKind::Temp, ..file("b", 1.0) },
        FileIo { context: FileIoContext { read: IoAccounting::CachePage, ..FileIoContext::STORAGE }, ..file("b", 1.0) },
        FileIo { database: Some("other".into()), ..file("b", 1.0) },
        FileIo { scope: Some(FileScope::Server), ..file("b", 1.0) },
        FileIo { stats_reset: Some("2026-10-10T12:00:00Z".into()), ..file("b", 1.0) },
        FileIo { write_operation: Some(FileWriteOperation::Flush), ..file("b", 1.0) },
    ];
    for other in others {
        assert!(!first.same_population(&other), "{other:?}");
        assert_eq!(kept(slow(24).chain([first.clone(), other])).unlisted_files.len(), 2);
    }
}

/// A sum with an unknown part is unknown, so a file without a time must not take the time of the others with it.
#[test]
fn files_without_a_time_are_added_up_apart() {
    for untimed in [FileIo { read_ms: None, ..file("b", 0.0) }, FileIo { write_ms: None, ..file("b", 0.0) }] {
        let others = kept(slow(24).chain([file("a", 1.0), untimed.clone(), untimed.clone()])).unlisted_files;
        assert_eq!(others.iter().map(|others| others.files).collect::<Vec<_>>(), [1, 2]);
        assert_eq!(others[1].total.read_ms.is_some(), untimed.read_ms.is_some());
        assert_eq!(others[1].total.write_ms.is_some(), untimed.write_ms.is_some());
    }
    let unsized_file = FileIo { read_bytes: None, ..file("b", 1.0) };
    let others = kept(slow(24).chain([file("a", 1.0), unsized_file])).unlisted_files;
    assert_eq!((others.len(), others[0].total.read_bytes), (1, None));
}

#[test]
fn a_second_read_replaces_the_first() {
    let mut pressure = kept(slow(30));
    assert_eq!(pressure.unlisted_files[0].files, 6);
    pressure.keep_files(vec![file("only", 1.0)]);
    assert_eq!((pressure.files.len(), pressure.unlisted_files.len()), (1, 0));
}
