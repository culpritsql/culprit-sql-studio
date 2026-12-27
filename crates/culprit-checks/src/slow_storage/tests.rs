//! Which file timings are storage, and when they are enough to say that storage is slow.
use super::{DECLARATION, SlowStorageDiagnosis};
use culprit_check_kit::{
    Check,
    evidence::requirements::assess_in,
    test_support::{ScanFixture, findings},
};
use culprit_model::{
    FileKind, Severity, Unit,
    check_evidence::CheckEvidence,
    coverage::{SourceState, sources},
    engine_access::EngineAccess,
    finding::Finding,
    resources::{FileIo, FileIoContext, FileScope, FileWriteOperation, IoAccounting},
    t,
};

/// A file that answers slowly often enough to matter, measured for a day.
fn file(name: &str) -> FileIo {
    FileIo {
        name: name.into(),
        kind: FileKind::Data,
        context: FileIoContext::STORAGE,
        database: Some("orders".into()),
        reads: 4_000.0,
        read_ms: Some(120_000.0),
        read_bytes: Some(4_000.0 * 8_192.0),
        writes: 4_000.0,
        write_ms: Some(120_000.0),
        write_bytes: Some(4_000.0 * 8_192.0),
        scope: Some(FileScope::Database),
        stats_reset: Some("2026-10-10T12:00:00Z".into()),
        queued_read_ms: None,
        queued_write_ms: None,
        logical_size: None,
        maximum_size: None,
        write_operation: Some(FileWriteOperation::Write),
    }
}

fn scan(files: Vec<FileIo>) -> ScanFixture {
    ScanFixture::healthy().pressure(|pressure| pressure.files = files)
}

fn slow_files(scan: &ScanFixture) -> Vec<Finding> {
    findings(&scan.clone().admit(), &SlowStorageDiagnosis)
}

fn evidence(scan: &ScanFixture) -> CheckEvidence {
    let scan = scan.clone().admit();
    assess_in(DECLARATION.requires, scan.base(), EngineAccess::admitted(scan.engine()))
}

#[test]
fn physical_storage_advice_requires_native_operation_meaning() {
    for accounting in [
        IoAccounting::StorageOperation,
        IoAccounting::CachePage,
        IoAccounting::PageServerResponse,
        IoAccounting::ReplicaLogAccounting,
        IoAccounting::Unknown,
    ] {
        let mut row = file("native-data");
        row.context.read = accounting;
        let scan = scan(vec![row.clone()]);
        let cases = slow_files(&scan);
        assert_eq!(cases.len(), usize::from(accounting == IoAccounting::StorageOperation));
        assert_eq!(scan.admit().base().fields().pressure.as_ref().unwrap().files, [row]);
    }
    for accounting in [
        IoAccounting::StorageOperation,
        IoAccounting::CachePage,
        IoAccounting::LogServiceWrite,
        IoAccounting::Simulated,
        IoAccounting::ReplicaLogAccounting,
        IoAccounting::NonDurableLog,
        IoAccounting::Unknown,
    ] {
        let mut row = file("native-log");
        row.kind = FileKind::Log;
        row.context.write = accounting;
        assert_eq!(slow_files(&scan(vec![row])).len(), usize::from(accounting == IoAccounting::StorageOperation));
    }
}

#[test]
fn unlike_replica_scope_reset_and_accounting_counters_never_cross_the_operation_floor_together() {
    let mut first = file("data-a");
    first.reads = 500.0;
    first.read_ms = Some(15_000.0);
    let mut second = first.clone();
    second.name = "data-b".into();
    assert_eq!(slow_files(&scan(vec![first.clone(), second.clone()])).len(), 1);
    for change in ["replica", "scope", "reset", "write-accounting", "write-operation"] {
        let mut changed = second.clone();
        match change {
            "replica" => changed.context.replica_id = Some("native-reader-replica".into()),
            "scope" => changed.scope = Some(FileScope::Server),
            "reset" => changed.stats_reset = None,
            "write-accounting" => changed.context.write = IoAccounting::Unknown,
            "write-operation" => changed.write_operation = Some(FileWriteOperation::Flush),
            _ => unreachable!(),
        }
        assert!(slow_files(&scan(vec![first.clone(), changed])).is_empty(), "{change}");
    }
}

#[test]
fn file_rate_uses_its_own_explicit_reset_and_scope_instead_of_the_database_counter_clock() {
    let severity = |change: &dyn Fn(&mut FileIo)| {
        let mut row = file("data");
        change(&mut row);
        slow_files(&scan(vec![row]))[0].severity
    };
    assert_eq!(severity(&|_| {}), Severity::Medium);
    assert_eq!(severity(&|row| row.stats_reset = None), Severity::Low);
    assert_eq!(severity(&|row| row.scope = Some(FileScope::Server)), Severity::Low);
    assert_eq!(severity(&|row| row.scope = None), Severity::Low);
}

#[test]
fn native_context_defines_finding_identity_and_references_without_translated_group_names() {
    let mut first = file("private-native-file");
    first.kind = FileKind::Log;
    let mut second = first.clone();
    second.context.replica_id = Some("replica-b".into());
    let scan = scan(vec![first.clone(), second.clone()]);
    let cases = slow_files(&scan);
    assert_eq!(cases.len(), 2);
    assert_ne!(cases[0].id, cases[1].id);
    let keys = cases.iter().map(|case| case.id.clone()).collect::<Vec<_>>();
    let findings = cases;
    for (finding, native) in findings.iter().zip([first, second]) {
        assert_eq!(finding.facts.storage_files, [native.reference()]);
        assert!(!finding.id.contains("private-native-file"));
        assert!(!finding.summary.contains("every commit"));
    }
    let later = scan.pressure(|pressure| {
        pressure.files.iter_mut().for_each(|row| {
            row.writes *= 2.0;
            row.write_ms = row.write_ms.map(|value| value * 2.0);
        });
    });
    assert_eq!(slow_files(&later).iter().map(|case| case.id.clone()).collect::<Vec<_>>(), keys);
}

#[test]
fn invalid_native_values_and_aggregate_overflow_do_not_authorize_storage_advice() {
    for (reads, time) in [(f64::INFINITY, 30_000.0), (1_000.0, f64::NAN), (1_000.0, -1.0)] {
        let mut row = file("invalid");
        row.reads = reads;
        row.read_ms = Some(time);
        assert!(slow_files(&scan(vec![row])).is_empty());
    }
    let mut first = file("overflow-a");
    first.reads = f64::MAX;
    first.read_ms = Some(f64::MAX);
    let mut second = first.clone();
    second.name = "overflow-b".into();
    assert!(slow_files(&scan(vec![first.clone(), second.clone()])).is_empty());
    assert!(matches!(evidence(&scan(vec![first, second])), CheckEvidence::Insufficient(_)));
    let mut first = file("time-overflow-a");
    first.read_ms = Some(f64::MAX);
    let mut second = first.clone();
    second.name = "time-overflow-b".into();
    let observed = scan(vec![first, second]);
    assert!(slow_files(&observed).is_empty());
    assert!(matches!(evidence(&observed), CheckEvidence::Insufficient(_)));
}

#[test]
fn native_log_grouping_keeps_each_reference_once_and_zero_operation_unknown_timing_cannot_hide_a_positive() {
    let mut active = file("native-log-a");
    active.kind = FileKind::Log;
    let mut idle = active.clone();
    idle.name = "native-idle-log".into();
    idle.writes = 0.0;
    idle.write_ms = None;
    let observed = scan(vec![active.clone(), idle]);
    assert!(matches!(evidence(&observed), CheckEvidence::Available));
    let cases = slow_files(&observed);
    assert_eq!(cases.len(), 1);
    assert_eq!(cases[0].facts.storage_files, [active.reference()]);
    assert_eq!(cases[0].metrics[1].value, active.writes);
    assert_eq!(cases[0].metrics[0].value, 30.0);
    let mut second = active.clone();
    second.name = "native-log-b".into();
    let together = scan(vec![active.clone(), second.clone()]);
    let cases = slow_files(&together);
    assert_eq!(cases.len(), 1);
    assert_eq!(cases[0].facts.storage_files, [active.reference(), second.reference()]);
    assert_eq!(cases[0].metrics[1].value, active.writes + second.writes);
}

#[test]
fn complete_storage_assessment_accepts_native_zeroes_and_explicitly_nondurable_log_exclusion() {
    let mut idle = file("idle");
    idle.reads = 0.0;
    idle.read_ms = Some(0.0);
    let mut non_durable = file("temporary-log");
    non_durable.kind = FileKind::Log;
    non_durable.context.write = IoAccounting::NonDurableLog;
    let observed = scan(vec![file("data"), idle, non_durable]);
    assert!(matches!(evidence(&observed), CheckEvidence::Available));
    let mut first = file("quiet-a");
    first.reads = 500.0;
    first.read_ms = Some(15_000.0);
    let mut second = first.clone();
    second.name = "quiet-b".into();
    let combined = scan(vec![first, second]);
    assert!(matches!(evidence(&combined), CheckEvidence::Available));
    assert_eq!(slow_files(&combined).len(), 1, "the operation floor applies to the same qualified population");
}

#[test]
fn mixed_unqualified_population_retains_physical_positives_but_cannot_look_healthy() {
    for accounting in [IoAccounting::CachePage, IoAccounting::PageServerResponse, IoAccounting::Unknown] {
        let mut unsupported = file("native-other");
        unsupported.context.read = accounting;
        let scan = scan(vec![file("physical"), unsupported]);
        let found = slow_files(&scan);
        assert_eq!(found.len(), 1);
        let CheckEvidence::AllBut { findings, .. } = evidence(&scan) else { panic!("{accounting:?}") };
        assert_eq!(findings, [found[0].id.clone()], "the data files are open, because one of them wasn't judged");
    }
    let mut no_reads = file("idle");
    no_reads.reads = 0.0;
    no_reads.read_ms = Some(0.0);
    assert!(matches!(evidence(&scan(vec![no_reads])), CheckEvidence::Insufficient(_)));
    let mut too_few = file("too-few");
    too_few.reads = 999.0;
    assert!(matches!(evidence(&scan(vec![too_few])), CheckEvidence::Insufficient(_)));
}

#[test]
fn native_file_source_failure_partial_and_missing_outcome_prevent_complete_storage_assessment() {
    let scan = scan(vec![file("physical")]);
    for state in [SourceState::Partial, SourceState::Unavailable, SourceState::Empty] {
        let observed = scan.clone().source(sources::FILE_LATENCY, state);
        assert!(!matches!(evidence(&observed), CheckEvidence::Available), "{state:?}");
        assert_eq!(slow_files(&observed).len(), 1, "partial source metadata does not erase a measured positive");
    }
    assert!(matches!(evidence(&scan.unread(sources::FILE_LATENCY)), CheckEvidence::Insufficient(_)));
}

/// What a scan keeps of a server with these files.
fn measured(files: Vec<FileIo>) -> ScanFixture {
    ScanFixture::healthy().pressure(|pressure| pressure.keep_files(files))
}

fn many(count: usize) -> Vec<FileIo> {
    (0..count).map(|at| file(&format!("data-{at:02}"))).collect()
}

/// A finding whose name depends on the files is reported as fixed and as new when a file comes or goes.
#[test]
fn a_finding_keeps_its_id_while_the_files_change() {
    let id = |files: Vec<FileIo>| {
        let found = slow_files(&measured(files));
        assert_eq!(found.len(), 1);
        found[0].id.clone()
    };
    let before = id(many(2));
    assert_eq!(id(many(3)), before, "one more file");
    assert_eq!(id(many(40)), before, "more files than the scan lists");
    assert_eq!(id(vec![file("moved")]), before, "another file");
    let mut restarted = many(2);
    restarted.iter_mut().for_each(|file| file.stats_reset = Some("2026-10-11T00:00:00Z".into()));
    assert_eq!(id(restarted), before, "counters that started over");
}

#[test]
fn storage_is_judged_by_every_file_and_lists_the_slowest() {
    let mut files = many(30);
    // The files that the list leaves out are fast, and read so often that the average of all is.
    files[24..].iter_mut().for_each(|file| (file.reads, file.read_ms) = (100_000.0, Some(100_000.0)));
    assert_eq!(slow_files(&scan(files[..24].to_vec())).len(), 1);
    let all = measured(files);
    // `slow_files` also takes the times of the others away. The 24 that are left are slow.
    assert!(SlowStorageDiagnosis.run(&all.clone().admit().scan()).unwrap().listed.is_empty());
    assert!(matches!(evidence(&all), CheckEvidence::Available));

    let found = slow_files(&measured(many(30))).remove(0);
    assert_eq!(found.metrics[1].value, 30.0 * 4_000.0, "the reads of all files");
    assert_eq!(found.facts.storage_files.len(), 24);
    let rest = &found.metrics[3];
    assert_eq!((rest.label.as_str(), rest.value), (t!("check.slow_storage.metric.more_files", n = 6).as_str(), 6.0));
    assert!(!slow_files(&measured(many(24)))[0].metrics.iter().any(|metric| metric.label == rest.label));
}

/// The slowest 24 files can all be data files. The log is still judged, without a file to name.
#[test]
fn a_slow_log_that_the_list_leaves_out_is_found() {
    let log = FileIo { kind: FileKind::Log, write_ms: Some(48_000.0), ..file("log") };
    let mut files = many(24);
    files.push(log);
    let found = slow_files(&measured(files));
    assert_eq!(found.len(), 2);
    assert!(found[1].facts.storage_files.is_empty());
    assert_eq!(found[1].subject.name, "log files");
    assert_eq!((found[1].metrics.len(), found[1].metrics[2].value), (3, 1.0));
}

/// Counters that started over at different times can't be added up, but it's still one subject.
#[test]
fn files_counted_since_different_times_give_one_finding() {
    let mut recent = file("recent");
    recent.stats_reset = Some("2026-10-11T00:00:00Z".into());
    recent.read_ms = Some(400_000.0);
    for files in [vec![file("older"), recent.clone()], vec![recent, file("older")]] {
        let found = slow_files(&scan(files));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].facts.storage_files[0].name, "recent", "the counters with the most time speak");
    }
}

#[test]
fn a_log_without_times_leaves_only_the_log_open() {
    let mut log = file("log");
    log.kind = FileKind::Log;
    let timed = scan(vec![file("data"), log.clone()]);
    let log_id = slow_files(&timed)[1].id.clone();
    log.write_ms = None;
    let CheckEvidence::AllBut { findings, .. } = evidence(&scan(vec![file("data"), log.clone()])) else {
        panic!("the data files were judged")
    };
    assert_eq!(findings, [log_id]);
    assert!(matches!(evidence(&scan(vec![log])), CheckEvidence::Insufficient(_)));
}

#[test]
fn governance_stalls_and_file_limits_are_exact_context_without_subtracting_latency_or_assigning_a_cause() {
    use culprit_model::resources::{FileSize, FileSizeLimit};
    let original = scan(vec![file("data")]);
    let original_finding = slow_files(&original).pop().unwrap();
    let observed = original.pressure(|pressure| {
        let native = &mut pressure.files[0];
        native.queued_read_ms = Some(culprit_model::Counter::new(9007199254740993));
        native.queued_write_ms = Some(culprit_model::Counter::new(0));
        native.logical_size = Some(FileSize::Bytes { bytes: culprit_model::Counter::new(9007199254740993) });
        native.maximum_size = Some(FileSizeLimit::Unlimited);
    });
    let finding = slow_files(&observed).pop().unwrap();
    assert_eq!(
        finding.metrics[0].value, 30.0,
        "native governance totals do not turn the cumulative average into disk service time"
    );
    assert_eq!(finding.severity, original_finding.severity);
    assert_eq!(finding.id, original_finding.id);
    assert_eq!(finding.summary, original_finding.summary);
    assert_eq!(finding.fix, original_finding.fix);
    assert_eq!(finding.facts.storage_files, original_finding.facts.storage_files);
    let context = finding.metrics.last().unwrap();
    assert_eq!(context.unit, Unit::Text);
    let exact = culprit_model::format::digits("9007199254740993".into());
    assert!(context.text.as_deref().unwrap().matches(&exact).count() >= 2);
    assert!(context.text.as_deref().unwrap().contains("0 ms"), "measured zero is retained independently");
    assert!(context.text.as_deref().unwrap().contains("storage, database and platform limits"));
    assert!(finding.caveats.contains(&t!("check.slow_storage.caveat.governance")));
}

#[test]
fn native_gauge_or_governance_context_alone_never_authorizes_a_storage_finding() {
    use culprit_model::resources::{FileSize, FileSizeLimit};
    let mut raw = file("native");
    raw.reads = 0.0;
    raw.read_ms = None;
    raw.queued_read_ms = Some(culprit_model::Counter::new(9007199254740993));
    raw.logical_size = Some(FileSize::NotApplicable);
    raw.maximum_size = Some(FileSizeLimit::NoGrowth);
    assert!(slow_files(&scan(vec![raw.clone()])).is_empty());
    raw.reads = 4000.0;
    raw.read_ms = Some(120_000.0);
    raw.context.read = IoAccounting::PageServerResponse;
    assert!(slow_files(&scan(vec![raw])).is_empty(), "native facts do not change remote accounting into disk timing");
}

#[test]
fn a_log_is_flushed_only_when_every_file_says_so() {
    use FileWriteOperation::{Flush, Write};
    let log = |name: &str, operation: Option<FileWriteOperation>| FileIo {
        kind: FileKind::Log,
        write_operation: operation,
        ..file(name)
    };
    let titled = |files: Vec<FileIo>| slow_files(&scan(files)).pop().unwrap().title;
    let flushed = titled(vec![log("one", Some(Flush)), log("two", Some(Flush))]);
    assert!(flushed.contains("flush"), "{flushed}");
    let mixed = titled(vec![log("one", Some(Flush)), log("two", Some(Write))]);
    assert!(!mixed.contains("flush") && mixed.contains("write"), "{mixed}");
}

/// The threshold is the average over a kind of file, of the operations that were timed.
#[test]
fn storage_is_slow_from_twenty_milliseconds_a_read_and_ten_a_log_write() {
    let slow = |kind: FileKind, mean_ms: f64, operations: f64| {
        let mut row = file("one");
        row.kind = kind;
        (row.reads, row.read_ms) = (operations, Some(mean_ms * operations));
        (row.writes, row.write_ms) = (operations, Some(mean_ms * operations));
        !slow_files(&scan(vec![row])).is_empty()
    };
    assert!(slow(FileKind::Data, 20.0, 1_000.0) && !slow(FileKind::Data, 19.9, 1_000.0));
    assert!(slow(FileKind::Log, 10.0, 1_000.0) && !slow(FileKind::Log, 9.9, 1_000.0));
    assert!(!slow(FileKind::Data, 20.0, 999.0));
    let mut idle = file("idle");
    idle.reads = 0.0;
    let both = slow_files(&scan(vec![idle, file("busy")])).pop().unwrap();
    assert_eq!(both.metrics[0].value, 30.0, "a file nobody read adds no time");
}

/// A file that knows only the number of its reads or only their time leaves the average to the files beside it.
#[test]
fn reads_without_a_count_or_a_time_add_nothing() {
    let time = Some(120_000.0);
    for (reads, read_ms) in [
        (0.0, time),
        (-4_000.0, time),
        (f64::NAN, time),
        (f64::INFINITY, time),
        (4_000.0, None),
        (4_000.0, Some(-120_000.0)),
        (4_000.0, Some(f64::NAN)),
        (4_000.0, Some(f64::INFINITY)),
    ] {
        let partial = FileIo { reads, read_ms, ..file("partial") };
        let found = slow_files(&scan(vec![partial, file("whole")])).pop().unwrap();
        assert_eq!((found.metrics[0].value, found.metrics[1].value), (30.0, 4_000.0), "{reads} reads, {read_ms:?}");
        assert_eq!(found.facts.storage_files, [file("whole").reference()]);
    }
}

#[test]
fn a_large_read_needs_every_file_to_say_how_much_it_moved() {
    let summary = |kilobytes: f64, second: Option<f64>| {
        let (mut one, mut two) = (file("one"), file("two"));
        one.read_bytes = Some(4_000.0 * kilobytes * 1_024.0);
        two.read_bytes = second.map(|kilobytes| 4_000.0 * kilobytes * 1_024.0);
        slow_files(&scan(vec![one, two])).pop().unwrap().summary
    };
    let plain = summary(8.0, Some(8.0));
    assert_eq!(summary(127.0, Some(0.9)), plain, "64 KB on average");
    assert_ne!(summary(128.0, Some(0.0)), plain);
    assert_eq!(summary(512.0, None), plain);
}

#[test]
fn a_queued_read_or_write_alone_names_governance() {
    let governed = |read: Option<u64>, write: Option<u64>| {
        let mut row = file("one");
        row.queued_read_ms = read.map(culprit_model::Counter::new);
        row.queued_write_ms = write.map(culprit_model::Counter::new);
        let caveats = slow_files(&scan(vec![row])).pop().unwrap().caveats;
        caveats.contains(&t!("check.slow_storage.caveat.governance"))
    };
    assert!(governed(Some(1), None) && governed(None, Some(1)));
    assert!(!governed(None, None));
}

/// The size of a request matters for reads in bulk. A log write has no such excuse.
#[test]
fn only_a_bulk_read_is_worded_with_its_size() {
    let sized = |kind: FileKind, kilobytes: f64| {
        let mut row = file("one");
        row.kind = kind;
        (row.writes, row.write_ms) = (row.reads, row.read_ms);
        row.read_bytes = Some(row.reads * kilobytes * 1_024.0);
        row.write_bytes = Some(row.writes * kilobytes * 1_024.0);
        let summary = slow_files(&scan(vec![row])).pop().unwrap().summary;
        let size = culprit_model::format::bytes(kilobytes * 1_024.0);
        summary.contains(&t!("check.slow_storage.summary.bulk", size = size))
    };
    assert!(sized(FileKind::Data, 64.0));
    assert!(!sized(FileKind::Data, 63.0));
    assert!(!sized(FileKind::Log, 64.0));
}
