//! Who is named when storage is slow, and what a reader is told if nobody can be.
use crate::slow_storage::{SlowStorageDiagnosis, asks_for_statements};
use culprit_check_kit::{
    statements_beside::{StatementBeside, StatementsBeside},
    test_support::{ScanFixture, findings},
};
use culprit_model::{
    Capability, FileKind, LocalizedText, MissingCapability, TelemetryInterval, UtcInstant,
    coverage::sources::FILE_LATENCY,
    finding::Finding,
    message,
    resources::{FileIo, FileIoContext, FileScope, FileWriteOperation, Pressure},
    workload::{
        QueryCosts,
        share::{StorageUse, StorageWork},
    },
};

fn file(kind: FileKind) -> FileIo {
    FileIo {
        name: "one".into(),
        kind,
        context: FileIoContext::STORAGE,
        database: Some("orders".into()),
        reads: 4_000.0,
        read_ms: Some(120_000.0),
        read_bytes: Some(4_000.0 * 8_192.0),
        writes: 4_000.0,
        write_ms: Some(120_000.0),
        write_bytes: Some(4_000.0 * 8_192.0),
        scope: Some(FileScope::Database),
        stats_reset: Some(ScanFixture::WINDOW_START.into()),
        queued_read_ms: None,
        queued_write_ms: None,
        logical_size: None,
        maximum_size: None,
        write_operation: Some(FileWriteOperation::Write),
    }
}

/// Statements that read these pages from storage and wrote these bytes to the log.
fn scan(file: FileIo, statements: &[(&str, Option<f64>, Option<f64>)]) -> ScanFixture {
    let base = ScanFixture::healthy()
        .with(|fields| fields.server.database = "orders".into())
        .pressure(|pressure| pressure.files = vec![file]);
    statements.iter().fold(base, |scan, (id, pages, log)| {
        scan.query(id, &format!("SELECT total FROM app.orders_{id}"), |query| {
            query.physical_reads = *pages;
            query.costs = Some(QueryCosts { log_bytes: *log, ..Default::default() });
        })
    })
}

fn found(scan: ScanFixture) -> Finding {
    let mut found = findings(&scan.admit(), &SlowStorageDiagnosis);
    assert_eq!(found.len(), 1);
    found.remove(0)
}

fn named(finding: &Finding) -> Vec<(&str, f64)> {
    finding.facts.used_storage.iter().map(|needed| (needed.query.as_str(), needed.used.own)).collect()
}

/// Nobody is named, and the reader is told why.
fn says(scan: ScanFixture, why: &str) {
    let finding = found(scan);
    assert_eq!(named(&finding), []);
    let last = finding.caveats.last().unwrap().to_string();
    assert!(last.starts_with(why), "{last}");
}

const READS: [(&str, Option<f64>, Option<f64>); 3] =
    [("41", Some(30_000.0), Some(0.0)), ("42", Some(60_000.0), None), ("43", Some(8_000.0), None)];

#[test]
fn slow_data_files_name_the_statements_that_read_the_most_from_storage() {
    let finding = found(scan(file(FileKind::Data), &READS));
    assert_eq!(named(&finding), [("42", 60_000.0), ("41", 30_000.0)], "the third one is one of many");
    let used = StorageUse { work: StorageWork::PagesRead, own: 60_000.0, listed: 98_000.0 };
    assert_eq!(finding.facts.used_storage[0].used, used);
    assert!(finding.queries.is_empty(), "nothing says that something is wrong with these statements");
    assert!(!finding.caveats.iter().any(|caveat| caveat.to_string().contains("nobody")), "{:?}", finding.caveats);
}

#[test]
fn a_slow_log_names_the_statements_that_wrote_the_most_to_it() {
    let writes = [("41", Some(90_000.0), Some(2_000_000.0)), ("42", Some(10.0), Some(3_000_000.0))];
    let finding = found(scan(file(FileKind::Log), &writes));
    assert_eq!(named(&finding), [("42", 3_000_000.0), ("41", 2_000_000.0)]);
    assert_eq!(finding.facts.used_storage[0].used.work, StorageWork::LogBytes);
}

#[test]
fn only_those_are_named_who_needed_a_tenth_of_it_and_three_at_most() {
    let reads = |own: &[f64]| {
        let ids = ["41", "42", "43", "44"];
        let statements: Vec<_> = ids.into_iter().zip(own).map(|(id, own)| (id, Some(*own), None)).collect();
        named(&found(scan(file(FileKind::Data), &statements))).iter().map(|(id, _)| id.to_string()).collect::<Vec<_>>()
    };
    assert_eq!(reads(&[90_000.0, 10_000.0]), ["41", "42"]);
    assert_eq!(reads(&[90_001.0, 9_999.0]), ["41"]);
    assert_eq!(reads(&[5_000.0, 6_000.0, 7_000.0, 8_000.0]), ["44", "43", "42"]);
    assert_eq!(reads(&[1_000.0]), ["41"], "as many as the files need to be judged");
}

#[test]
fn a_few_reads_or_writes_name_nobody() {
    let read = |pages| scan(file(FileKind::Data), &[("41", Some(pages), None)]);
    says(read(999.0), "None of the listed statements read much from storage in this time");
    says(read(0.0), "None of the listed statements read much from storage");
    says(scan(file(FileKind::Data), &[]), "None of the listed statements read much from storage");
    let wrote = |bytes| scan(file(FileKind::Log), &[("41", None, Some(bytes))]);
    says(wrote(511_999.0), "None of the listed statements wrote much to the log in this time");
    assert_eq!(named(&found(wrote(512_000.0))), [("41", 512_000.0)]);
}

/// What a statement did before the files were counted is no part of what made them slow.
#[test]
fn numbers_from_another_time_name_nobody() {
    let since = |files: Option<&str>, server: Option<&str>, statements: Option<&str>| {
        let file = FileIo { stats_reset: files.map(Into::into), ..file(FileKind::Data) };
        scan(file, &READS)
            .with(|fields| fields.server.started_at = server.map(Into::into))
            .workload(|workload| workload.window_start = statements.map(Into::into))
    };
    let (earlier, start, later) = ("2026-10-01T11:59:59Z", ScanFixture::WINDOW_START, "2026-10-01T12:00:01Z");
    for files in [earlier, start] {
        let finding = found(since(Some(files), None, Some(start)));
        assert_eq!(named(&finding).len(), 2, "{files}");
        assert!(!finding.caveats.iter().any(|caveat| caveat.to_string().contains("since when")), "{files}");
    }
    let why = "Nobody is named here, because the numbers of the statements can begin before these file statistics.";
    says(since(Some(later), Some(earlier), Some(start)), why);
    says(since(Some(earlier), Some(earlier), None), why);
    // Without a date of the files, the start of the server is the earliest that they can have.
    let undated = found(since(None, Some(start), Some(start)));
    assert_eq!(named(&undated).len(), 2);
    let told = undated.caveats.last().unwrap().to_string();
    assert!(told.starts_with("The server doesn’t say since when it has counted these files."), "{told}");
    says(since(None, Some(later), Some(start)), why);
    says(since(None, None, Some(start)), why);
}

#[test]
fn a_source_without_the_number_is_named() {
    let without = [("41", None, None), ("42", None, None)];
    let says_so = |kind, statements, what| {
        says(
            scan(file(kind), statements),
            &format!("Nobody is named here, because fixture-workload doesn’t say {what}"),
        );
    };
    says_so(FileKind::Data, &without, "how much each statement read from these files.");
    says_so(FileKind::Log, &without, "how much each statement wrote to these files.");
    // One reads from tables and from its own temporary data, and the number is that of both.
    says_so(FileKind::Temp, &READS, "how much each statement read from these files.");
    // What isn't a number of pages counts as not measured.
    let [no, endless] = [f64::NAN, f64::INFINITY].map(Some);
    let some = [("41", None, None), ("42", Some(60_000.0), None), ("43", no, None), ("44", endless, None)];
    assert_eq!(named(&found(scan(file(FileKind::Data), &some))), [("42", 60_000.0)]);
}

#[test]
fn a_report_without_statements_says_why_it_has_none() {
    let without = |missing: Vec<MissingCapability>| {
        scan(file(FileKind::Data), &[]).with(|fields| {
            fields.workload = None;
            fields.server.missing = missing;
        })
    };
    says(
        without(vec![]),
        "Nobody is named here, because the statements weren’t read together with these file statistics.",
    );
    let missing = |capability, reason| MissingCapability {
        capability,
        reason: LocalizedText::new(reason),
        fix: None,
        action: None,
    };
    let two = vec![
        missing(Capability::QueryPlans, message!("view.request_code.compiling")),
        missing(Capability::StatementStats, message!("view.counter_ratios.summary.partial")),
    ];
    says(
        without(two.clone()),
        "Nobody is named here, because this report has no statements. The source read is partial or unavailable.",
    );
    // A saved capture of the files never has them. The server didn't refuse anything.
    let saved = without(two).admit().saved_from(FILE_LATENCY);
    let told = findings(&saved, &SlowStorageDiagnosis).remove(0).caveats.last().unwrap().to_string();
    assert!(told.contains("the statements weren’t read together with these file statistics"), "{told}");
}

#[test]
fn statements_of_one_database_say_nothing_about_the_files_of_another() {
    let of =
        |database: Option<&str>| scan(FileIo { database: database.map(Into::into), ..file(FileKind::Data) }, &READS);
    says(of(Some("reports")), "Nobody is named here, because this report only has the statements of orders");
    for shared_or_own in [None, Some("ORDERS")] {
        assert_eq!(named(&found(of(shared_or_own))).len(), 2, "{shared_or_own:?}");
    }
}

/// A saved reading of the files has no statements. Another read of the same database brings them.
#[test]
fn statements_of_another_read_are_named_if_the_server_counted_the_files_in_that_time() {
    let beside = |started_at: Option<&str>, reads: Option<f64>| StatementsBeside {
        source: "Query Store".into(),
        interval: TelemetryInterval {
            native_id: "one hour".into(),
            from: "2026-10-01T12:00:00Z".into(),
            until: "2026-10-01T13:00:00Z".into(),
        },
        server_started_at: started_at.map(|at| UtcInstant::parse(at).unwrap()),
        statements: vec![StatementBeside { query: "41".into(), physical_reads: reads, log_bytes: Some(600_000.0) }],
    };
    let judged = |kind, own_start: Option<&str>, beside| {
        let scan = scan(FileIo { stats_reset: None, ..file(kind) }, &[]).with(|fields| {
            fields.workload = None;
            fields.server.started_at = own_start.map(Into::into);
        });
        findings(&scan.admit().with_statements_beside(beside), &SlowStorageDiagnosis).remove(0)
    };
    let (before, during) = (Some("2026-10-01T12:00:00Z"), Some("2026-10-01T12:00:01Z"));
    let of_data = |beside| judged(FileKind::Data, None, beside);

    assert_eq!(named(&of_data(beside(before, Some(5_000.0)))), [("41", 5_000.0)]);
    assert_eq!(named(&judged(FileKind::Log, None, beside(before, None))), [("41", 600_000.0)]);
    assert_eq!(named(&judged(FileKind::Data, before, beside(during, Some(5_000.0)))), [("41", 5_000.0)]);
    for (finding, why) in [
        (of_data(beside(during, Some(5_000.0))), "the numbers of the statements can begin before"),
        (of_data(beside(None, Some(5_000.0))), "the numbers of the statements can begin before"),
        (of_data(beside(before, None)), "Query Store doesn’t say how much each statement read from these files."),
    ] {
        let told = finding.caveats.last().unwrap().to_string();
        assert!(named(&finding).is_empty() && told.contains(why), "{told}");
    }
    // The scan's own statements are of its own time, so they come first.
    let both = scan(file(FileKind::Data), &READS).admit().with_statements_beside(beside(before, Some(5_000.0)));
    assert_eq!(named(&findings(&both, &SlowStorageDiagnosis)[0]), [("42", 60_000.0), ("41", 30_000.0)]);
}

#[test]
fn a_history_is_asked_for_only_if_it_can_say_who_used_a_slow_storage() {
    let asks = |file: FileIo| asks_for_statements(&Pressure { files: vec![file], ..Default::default() });
    let took = |kind, average: f64| {
        let ms = Some(4_000.0 * average);
        FileIo { read_ms: ms, write_ms: ms, ..file(kind) }
    };
    assert!(asks(took(FileKind::Data, 20.0)) && !asks(took(FileKind::Data, 19.9)));
    assert!(asks(took(FileKind::Log, 10.0)) && !asks(took(FileKind::Log, 9.9)));
    assert!(!asks(took(FileKind::Temp, 90.0)), "no source splits what a statement read into tables and temporary data");
    let slow = [took(FileKind::Temp, 90.0), took(FileKind::Data, 90.0)];
    assert!(asks_for_statements(&Pressure { files: slow.into(), ..Default::default() }));
}
