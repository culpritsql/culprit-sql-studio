use super::*;

#[test]
fn process_totals_require_exact_names_and_units_and_preserve_missing_values() {
    let mut sample = LocalResources::default();
    process(
        &mut sample,
        "VmRSS:\t123 kB\nVmHWM: 870 kB\nRssAnon: 44 kB\nRssFile: 79 kB",
        "cancelled_write_bytes: 987\nwrite_bytes: 6789",
    );
    assert_eq!(sample.resident_bytes, Some(123 * 1024));
    assert_eq!(sample.peak_resident_bytes, Some(870 * 1024));
    assert_eq!(sample.anonymous_bytes, Some(44 * 1024));
    assert_eq!(sample.written_bytes, Some(6789));
    assert_eq!(sample.cancelled_write_bytes, Some(987));
    process(&mut sample, "VmRSS: 123 MB\nRssAnon: 18446744073709551615 kB", "cancelled_write_bytes: 0");
    assert_eq!(sample.resident_bytes, None);
    assert_eq!(sample.anonymous_bytes, None);
    assert_eq!(sample.written_bytes, None);
    assert_eq!(sample.cancelled_write_bytes, Some(0));
}

#[tokio::test]
async fn read_sizes_without_creating_a_journal_or_assuming_an_unseen_database_is_empty() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for (owner, name, size) in [
        ("outbox", CAPTURE_JOURNAL_FILENAME, 11),
        ("archive", DELIVERY_JOURNAL_FILENAME, 12),
        ("delivery", DELIVERY_JOURNAL_FILENAME, 13),
        (FLEET_STATE, SCHEDULE_JOURNAL_FILENAME, 14),
        ("scratch", "scratch.data", 15),
    ] {
        let path = root.join(owner);
        fs::create_dir(&path).unwrap();
        fs::write(path.join(name), vec![0; size]).unwrap();
    }
    let wal = root.join("delivery").join(format!("{DELIVERY_JOURNAL_FILENAME}-wal"));
    fs::write(&wal, [0; 16]).unwrap();
    let observed = sample(root).await;
    assert_eq!(observed.outbox.database, Some(11));
    assert_eq!(observed.archive.database, Some(12));
    assert_eq!(observed.delivery.database, Some(13));
    assert_eq!(observed.fleet.database, Some(14));
    assert_eq!(observed.scratch_bytes, Some(15));
    assert_eq!(observed.delivery.wal, Some(16));
    assert_eq!(observed.outbox.wal, Some(0));
    fs::remove_file(wal).unwrap();
    let absent = root.join("other");
    assert_eq!(measure(&absent).outbox.wal, None);
    assert!(!absent.exists());
}

#[test]
fn scratch_omits_partial_counts_and_never_descends_into_directories() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(scratch(dir.path()), Some(0));
    for n in 0..MAX_SCRATCH_ENTRIES {
        fs::write(dir.path().join(n.to_string()), [0]).unwrap();
    }
    assert_eq!(scratch(dir.path()), Some(MAX_SCRATCH_ENTRIES as u64));
    fs::write(dir.path().join("overflow"), [0]).unwrap();
    assert_eq!(scratch(dir.path()), None);
    let nested = tempfile::tempdir().unwrap();
    fs::create_dir(nested.path().join("child")).unwrap();
    assert_eq!(scratch(nested.path()), None);
}

#[cfg(unix)]
#[test]
fn linked_files_and_directories_never_supply_sizes() {
    use std::os::unix::fs::symlink;
    let root = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    fs::write(other.path().join(CAPTURE_JOURNAL_FILENAME), [0; 7]).unwrap();
    symlink(other.path(), root.path().join("outbox")).unwrap();
    let scratch = root.path().join("scratch");
    fs::create_dir(&scratch).unwrap();
    symlink(other.path().join(CAPTURE_JOURNAL_FILENAME), scratch.join("item")).unwrap();
    let measured = measure(root.path());
    assert_eq!(measured.scratch_bytes, None);
    assert_eq!(measured.outbox.database, None);
}
