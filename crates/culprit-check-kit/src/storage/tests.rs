//! What one storage finding is about, and which files let somebody judge the storage.
use super::{StorageCoverage, storage_subject, timing_coverage};
use culprit_model::{
    FileKind,
    resources::{FileIo, FileIoContext, FileScope, FileWriteOperation, IoAccounting, StorageIdentities},
};

fn file(name: &str, kind: FileKind) -> FileIo {
    FileIo {
        name: name.into(),
        kind,
        context: FileIoContext::STORAGE,
        database: Some("orders".into()),
        reads: 1_000.0,
        read_ms: Some(5_000.0),
        queued_read_ms: None,
        read_bytes: None,
        writes: 1_000.0,
        write_ms: Some(5_000.0),
        queued_write_ms: None,
        write_bytes: None,
        logical_size: None,
        maximum_size: None,
        scope: Some(FileScope::Database),
        stats_reset: Some("2026-10-10T12:00:00Z".into()),
        write_operation: Some(FileWriteOperation::Write),
    }
}

/// What is changed in a file, and how.
type Change = (&'static str, fn(&mut FileIo));

fn changed(change: impl Fn(&mut FileIo)) -> FileIo {
    let mut file = file("data-a", FileKind::Data);
    change(&mut file);
    file
}

#[test]
fn a_subject_is_the_files_of_one_kind_and_neither_which_they_are_nor_how_they_are_counted() {
    let subject = |file: &FileIo| storage_subject(file, StorageIdentities::new("orders")).unwrap();
    let data = subject(&changed(|_| {}));
    let same: [Change; 5] = [
        ("another file", |file| file.name = "data-b".into()),
        ("a restart", |file| file.stats_reset = Some("2026-10-11T12:00:00Z".into())),
        ("an unknown start", |file| file.stats_reset = None),
        ("another way to count", |file| file.context.read = IoAccounting::CachePage),
        ("a write, which nobody judges for data", |file| file.write_operation = Some(FileWriteOperation::Flush)),
    ];
    for (what, change) in same {
        assert_eq!(subject(&changed(change)), data, "{what}");
    }
    let other: [Change; 4] = [
        ("kind", |file| file.kind = FileKind::Log),
        ("database", |file| file.database = Some("billing".into())),
        ("scope", |file| file.scope = Some(FileScope::Server)),
        ("replica", |file| file.context.replica_id = Some("replica-b".into())),
    ];
    for (what, change) in other {
        assert_ne!(subject(&changed(change)), data, "{what}");
    }
    let log = |operation| subject(&FileIo { write_operation: Some(operation), ..file("log", FileKind::Log) });
    assert_ne!(log(FileWriteOperation::Write), log(FileWriteOperation::Flush), "two speeds of one log");
}

/// The names of the files that nobody can judge, and whether there are others that were judged.
fn open(files: &[FileIo]) -> Option<(Vec<&str>, bool)> {
    match timing_coverage(files, false) {
        StorageCoverage::Timed => None,
        StorageCoverage::Untimed => Some((Vec::new(), false)),
        StorageCoverage::Incomplete { files, others_timed } => {
            Some((files.iter().map(|file| file.name.as_str()).collect(), others_timed))
        }
    }
}

#[test]
fn a_file_that_cannot_be_judged_leaves_the_others_judged() {
    let data = file("data", FileKind::Data);
    let mut untimed = file("log", FileKind::Log);
    untimed.write_ms = None;
    assert_eq!(open(std::slice::from_ref(&data)), None);
    assert_eq!(open(&[data.clone(), untimed.clone()]), Some((vec!["log"], true)));
    assert_eq!(open(std::slice::from_ref(&untimed)), Some((vec!["log"], false)));
    let mut few = file("few", FileKind::Temp);
    few.reads = 999.0;
    assert_eq!(open(&[data.clone(), few.clone()]), Some((vec!["few"], true)), "too few reads for an average");
    few.reads = 1_000.0;
    assert_eq!(open(&[data.clone(), few]), None);
    let mut broken = file("broken", FileKind::Data);
    broken.reads = f64::NAN;
    assert_eq!(open(&[data.clone(), broken.clone(), untimed]), Some((vec!["broken", "log"], true)));
    (broken.reads, broken.read_ms) = (0.0, Some(1.0));
    assert_eq!(open(&[data, broken]), Some((vec!["broken"], true)), "time without a read");
}

/// Nobody judges how fast an error log or a configuration file is. MySQL counts them among its files.
#[test]
fn a_file_of_another_kind_leaves_nothing_open() {
    let other = file("errmsg.sys", FileKind::Other);
    assert_eq!(open(&[file("data", FileKind::Data), other.clone()]), None);
    assert_eq!(open(&[other]), Some((Vec::new(), false)), "it doesn't show either that the storage is fast");
}

#[test]
fn a_read_without_rows_has_no_timing_to_judge() {
    let data = file("data", FileKind::Data);
    assert_eq!(timing_coverage([], true), StorageCoverage::Untimed);
    assert_eq!(timing_coverage([&data], true), StorageCoverage::Incomplete { files: vec![&data], others_timed: false });
}
