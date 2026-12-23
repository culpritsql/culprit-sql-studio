use super::*;
use crate::views::dashboard::tests::{Report, flagged};
use culprit_check_kit::test_support::{ScanFixture, profile::PROFILE};
use culprit_model::{
    MissingCapability, SignalScope,
    finding::{Finding, FindingCause, FindingFacts, QueryRef},
    message,
    profile::ReportingProfile,
    resources::{FileIoContext, ReplicaCondition, SignalStatus, SignalUnit, StorageIdentities},
};

/// An engine whose files are called by their own name, with the shared reasons for what it didn't measure.
static NAMES_FILES: Profile =
    Profile { reporting: &ReportingProfile { native_readings: None, ..*PROFILE.reporting }, ..PROFILE };

fn empty() -> ScanFixture {
    ScanFixture::of(&NAMES_FILES)
}

fn report(files: Vec<FileIo>) -> Report {
    let scan = empty()
        .with(|fields| fields.server.database = "shop".into())
        .pressure(|pressure| pressure.files = files)
        .admit();
    Report { scan, findings: Vec::new() }
}

fn storage_report(files: Vec<FileIo>, slow: &[&FileIo]) -> Report {
    let mut report = report(files);
    let mut finding = flagged(DashboardSignalSlot::SlowStorage, "Slow files", Severity::High);
    finding.facts.storage_files = slow.iter().map(|file| file.reference()).collect();
    report.findings.push(finding);
    report
}

fn storage(report: &Report) -> Tile {
    let database = &report.scan.base().fields().server.database;
    let identities = StorageIdentities::new(database, Some(report.scan.file_stamps()));
    report.readings().storage(&report.evidence(), identities)
}

fn file(name: &str, kind: FileKind) -> FileIo {
    FileIo {
        name: name.into(),
        name_token: None,
        kind,
        context: FileIoContext::STORAGE,
        database: Some("shop".into()),
        reads: 2_000.0,
        read_ms: Some(2_000.0),
        read_bytes: None,
        writes: 2_000.0,
        write_ms: Some(4_000.0),
        write_bytes: None,
        scope: Some(FileScope::Database),
        stats_reset: Some("2026-11-12T10:00:00Z".into()),
        queued_read_ms: None,
        queued_write_ms: None,
        logical_size: None,
        maximum_size: None,
        write_operation: Some(FileWriteOperation::Write),
    }
}

fn bound_file() -> FileIo {
    let mut file = file("data", FileKind::Data);
    file.name_token = Some(culprit_model::RedactionToken::parse(&format!("redacted-{}", "a".repeat(64))).unwrap());
    file
}

#[test]
fn matching_file_names_and_tokens_cannot_carry_severity_across_reset_epochs() {
    use culprit_model::resources::StorageIdentities;

    let first = bound_file();
    let mut later = first.clone();
    later.stats_reset = Some("2026-11-12T11:00:00Z".into());
    let report = storage_report(vec![first.clone(), later.clone()], &[&first]);
    let identities =
        StorageIdentities::new(&report.scan.base().fields().server.database, Some(report.scan.file_stamps()));
    let first_id = identities.key(&first.reference()).unwrap();
    let later_id = identities.key(&later.reference()).unwrap();
    assert_ne!(first_id, later_id);

    let tile = storage(&report);
    assert_eq!(tile.items.len(), 2);
    let status = |key: String| tile.items.iter().find(|item| item.id == key).unwrap().status;
    assert_eq!(status(first_id), Some(severity_status(Severity::High)));
    assert_eq!(status(later_id), Some(TileStatus::Info));
}

#[test]
fn detached_storage_rows_show_timings_without_matching_findings_by_label() {
    let detached = file("data", FileKind::Data);
    let bound = bound_file();
    let report = storage_report(vec![detached.clone(), detached.clone(), bound.clone()], &[&detached, &bound]);

    let tile = storage(&report);
    let [first, second, bound] = tile.items.as_slice() else { panic!("expected three measured files") };
    assert_ne!(first.id, second.id);
    assert_eq!(first.value, bound.value);
    assert_eq!(first.status, Some(TileStatus::Info));
    assert_eq!(second.status, Some(TileStatus::Info));
    assert_eq!(bound.status, Some(severity_status(Severity::High)));
}

#[test]
fn coherent_physical_read_and_log_populations_keep_their_native_operation_labels() {
    let data = file("data", FileKind::Data);
    let mut log = file("log", FileKind::Log);
    log.write_operation = Some(FileWriteOperation::Flush);
    let tile = storage(&report(vec![data, log]));
    assert_eq!(tile.status, TileStatus::Info);
    assert_eq!(tile.metrics.len(), 2);
    assert_eq!(tile.metrics[0].value, Some(1.0));
    assert_eq!(tile.metrics[1].value, Some(2.0));
    assert_eq!(tile.metrics[1].label, t!("view.dashboard.storage.metric.log_flush"));
}

#[test]
fn unlike_replica_accounting_reset_scope_and_file_kind_do_not_form_one_dashboard_average() {
    let first = file("native-a", FileKind::Data);
    for changed in ["replica", "accounting", "reset", "scope", "kind"] {
        let mut second = file("native-b", FileKind::Data);
        match changed {
            "replica" => second.context.replica_id = Some("replica-b".into()),
            "accounting" => second.context.read = IoAccounting::CachePage,
            "reset" => second.stats_reset = None,
            "scope" => second.scope = Some(FileScope::Server),
            "kind" => second.kind = FileKind::Temp,
            _ => unreachable!(),
        }
        assert!(coherent_latency(&[first.clone(), second.clone()], false).is_none(), "{changed}");
        let tile = storage(&report(vec![first.clone(), second]));
        assert!(tile.metrics.is_empty(), "{changed}");
        assert_eq!(tile.items.len(), 2, "native observations remain visible: {changed}");
        assert_ne!(tile.items[0].id, tile.items[1].id);
        assert_eq!(tile.status, TileStatus::Info);
    }
}

#[test]
fn one_log_flush_does_not_relabel_other_log_writes_as_flushes() {
    let first = file("log-a", FileKind::Log);
    let mut second = file("log-b", FileKind::Log);
    second.write_operation = Some(FileWriteOperation::Flush);
    let tile = storage(&report(vec![first, second]));
    assert!(tile.metrics.is_empty());
    assert_eq!(tile.items.len(), 2);
    assert!(tile.items.iter().any(|item| item.value.as_deref().is_some_and(|value| value.contains("per flush"))));
    assert!(tile.items.iter().any(|item| item.value.as_deref().is_some_and(|value| value.contains("per write"))));
    assert_eq!(tile.takeaway, t!("view.dashboard.storage.mixed"));
}

#[test]
fn non_storage_timings_are_visible_with_native_accounting_and_without_disk_speed_metrics() {
    for (kind, read, write) in [
        (FileKind::Data, IoAccounting::CachePage, IoAccounting::Unknown),
        (FileKind::Other, IoAccounting::CachePage, IoAccounting::Unknown),
        (FileKind::Data, IoAccounting::PageServerResponse, IoAccounting::Simulated),
        (FileKind::Log, IoAccounting::Unknown, IoAccounting::LogServiceWrite),
        (FileKind::Log, IoAccounting::Unknown, IoAccounting::ReplicaLogAccounting),
        (FileKind::Log, IoAccounting::Unknown, IoAccounting::NonDurableLog),
        (FileKind::Data, IoAccounting::Unknown, IoAccounting::Unknown),
    ] {
        let mut row = file("native", kind);
        row.context = FileIoContext { read, write, replica_id: Some("native-replica".into()) };
        let tile = storage(&report(vec![row]));
        let value = tile.items[0].value.as_deref().unwrap();
        // The takeaway names the highest average as its row words it, in the row's own accounting unit.
        assert!(tile.takeaway.contains(value), "{}", tile.takeaway);
        assert!(tile.metrics.is_empty());
        assert_eq!(tile.items.len(), 1);
        let unit = if kind == FileKind::Log { write } else { read };
        assert!(value.contains(&t!("core.io.accounting", accounting = unit.key())), "{value}");
        let detail = tile.detail.as_deref().unwrap();
        assert!(detail.contains("native-replica"), "{detail}");
        assert!(detail.contains("not a measure of disk speed"), "{detail}");
        assert_eq!(tile.items[0].status, Some(TileStatus::Info));
    }
}

#[test]
fn coherent_quiet_log_files_use_native_total_time_and_zero_operation_rows_do_not_hide_their_average() {
    let mut first = file("redo-a", FileKind::Log);
    first.writes = 500.0;
    first.write_ms = Some(1_000.0);
    let mut second = first.clone();
    second.name = "redo-b".into();
    second.writes = 1_500.0;
    second.write_ms = Some(6_000.0);
    let mut idle = first.clone();
    idle.name = "idle-log".into();
    idle.writes = 0.0;
    idle.write_ms = None;
    let tile = storage(&report(vec![first, second, idle]));
    assert_eq!(tile.metrics.len(), 1);
    assert_eq!(tile.metrics[0].value, Some(3.5));
    assert_eq!(tile.metrics[0].label, t!("view.dashboard.storage.metric.log_write"));
    assert_eq!(tile.items.len(), 2, "raw positive native files retain their identities");
}

#[test]
fn governance_and_file_gauges_keep_the_dashboard_summary_concise_and_native_accounting_unchanged() {
    use culprit_model::resources::{FileSize, FileSizeLimit};
    let native = file("native-data", FileKind::Data);
    let before = storage(&report(vec![native.clone()]));
    let mut with_context = native;
    with_context.queued_read_ms = Some(culprit_model::Counter::new(9007199254740993));
    with_context.queued_write_ms = Some(culprit_model::Counter::new(0));
    with_context.logical_size = Some(FileSize::Bytes { bytes: culprit_model::Counter::new(0) });
    with_context.maximum_size = Some(FileSizeLimit::Unlimited);
    let after = storage(&report(vec![with_context.clone()]));
    assert_eq!(after.metrics[0].value, before.metrics[0].value);
    assert_eq!(after.items[0].id, before.items[0].id);
    assert_eq!(after.items[0].value, before.items[0].value);
    assert_eq!(after.status, before.status);
    assert_eq!(after.detail, before.detail, "independent file facts belong in the file's expanded details");
    let details = with_context.recorded_details();
    assert!(details.iter().any(|detail| detail.contains(&culprit_model::format::digits("9007199254740993".into()))));
    assert!(details.iter().any(|detail| detail.contains("0 ms")));
    assert!(details.iter().any(|detail| detail.contains("0 bytes")));
    assert!(details.iter().any(|detail| detail.contains("storage, database and platform limits")));
    with_context.context.read = IoAccounting::PageServerResponse;
    with_context.context.write = IoAccounting::Simulated;
    let remote = storage(&report(vec![with_context]));
    assert!(remote.metrics.is_empty());
    assert_eq!(remote.items[0].status, Some(TileStatus::Info));
    assert!(remote.takeaway.contains(remote.items[0].value.as_deref().unwrap()), "{}", remote.takeaway);
}

/// Reads of one file with this average, in milliseconds.
fn reads(name: &str, count: f64, average: f64) -> FileIo {
    let mut file = file(name, FileKind::Data);
    (file.reads, file.read_ms, file.writes, file.write_ms) = (count, Some(count * average), 0.0, None);
    file
}

fn labels(tile: &Tile) -> Vec<&str> {
    tile.items.iter().map(|item| item.label.as_str()).collect()
}

/// An average needs a thousand operations, whatever number of files they come from.
#[test]
fn an_average_needs_enough_operations() {
    let average = |files: &[FileIo], log| coherent_latency(files, log).map(|(average, _)| average);
    assert_eq!(average(&[reads("a", 999.0, 2.0)], false), None);
    assert_eq!(average(&[reads("a", 1_000.0, 2.0)], false), Some(2.0));
    assert_eq!(average(&[reads("a", 500.0, 2.0), reads("b", 499.0, 4.0)], false), None);
    assert_eq!(average(&[reads("a", 500.0, 2.0), reads("b", 500.0, 4.0)], false), Some(3.0));
    assert_eq!(average(&[reads("a", 1_000.0, 2.0)], true), None, "data files hold no log writes");
    let mut other = reads("a", 1_000.0, 2.0);
    other.kind = FileKind::Other;
    assert_eq!(average(&[other], false), None);
    let mut untimed = reads("b", 1_000.0, 2.0);
    untimed.read_ms = None;
    assert_eq!(average(&[reads("a", 1_000.0, 2.0), untimed], false), None, "part of the time is unknown");
}

/// A log is waited on for its writes, and any other file for its reads.
#[test]
fn a_file_is_judged_by_the_operation_a_statement_waits_for() {
    let mut log = file("log", FileKind::Log);
    assert_eq!(waited_latency(&log), Some((2.0, 2_000.0, Waited::Write)));
    log.write_operation = Some(FileWriteOperation::Flush);
    assert_eq!(waited_latency(&log), Some((2.0, 2_000.0, Waited::Flush)));
    log.write_ms = Some(0.0);
    assert_eq!(waited_latency(&log), Some((0.0, 2_000.0, Waited::Flush)));
    for wrong in [-1.0, f64::NAN, f64::INFINITY] {
        log.write_ms = Some(wrong);
        assert_eq!(waited_latency(&log), None, "{wrong}");
    }
    assert_eq!(waited_latency(&file("data", FileKind::Data)), Some((1.0, 2_000.0, Waited::Read)));
    let mut unread = file("data", FileKind::Data);
    unread.read_ms = None;
    assert_eq!(waited_latency(&unread), None);
}

/// The takeaway names the averages that the scan measured, and says why when there is none.
#[test]
fn the_takeaway_says_what_was_measured() {
    let mut log = file("log", FileKind::Log);
    let said = |files: Vec<FileIo>| storage(&report(files)).takeaway;
    assert_eq!(said(vec![reads("a", 1_000.0, 2.0)]), "Reads average 2 ms.");
    assert_eq!(said(vec![log.clone()]), "Log writes average 2 ms.");
    assert_eq!(said(vec![reads("a", 1_000.0, 2.0), log.clone()]), "Reads average 2 ms; log writes 2 ms.");
    log.write_operation = Some(FileWriteOperation::Flush);
    assert_eq!(said(vec![log]), "Log flushes average 2 ms.");
    assert_eq!(said(vec![reads("a", 999.0, 2.0)]), "Too few storage operations to judge speed.");

    let mut later = reads("b", 999.0, 2.0);
    later.stats_reset = None;
    let few = "Too few storage operations";
    assert!(said(vec![reads("a", 999.0, 2.0), later.clone()]).starts_with(few));
    later.reads = 1_000.0;
    assert!(said(vec![reads("a", 999.0, 2.0), later]).starts_with("Files are counted over different periods"));

    let cached = |name: &str, average: f64| {
        let mut file = reads(name, 1_000.0, average);
        file.context.read = IoAccounting::CachePage;
        file
    };
    assert!(said(vec![cached("a", 2.0), cached("b", 3.0), cached("c", 3.0)]).starts_with("b has the highest"));
}

#[test]
fn a_finding_about_the_files_leads_the_storage_tile() {
    let slow = bound_file();
    let mut found = storage_report(vec![slow.clone()], &[&slow]);
    let tile = storage(&found);
    assert_eq!((tile.status, tile.takeaway.as_str()), (TileStatus::Bad, "Slow files."));
    found.findings[0].inactive = true;
    assert_eq!(storage(&found).takeaway, "Reads average 1 ms.");
}

#[test]
fn a_scan_without_file_timings_says_why() {
    let refused = |files| {
        let scan = empty()
            .pressure(|pressure| pressure.files = files)
            .source(culprit_model::coverage::sources::FILE_LATENCY, culprit_model::SourceState::Unavailable)
            .admit();
        storage(&Report { scan, findings: Vec::new() })
    };
    let tile = refused(Vec::new());
    assert_eq!((tile.status, tile.items.len()), (TileStatus::Unavailable, 0));
    assert!(tile.detail.unwrap().contains("denied"));
    let mut untimed = file("data", FileKind::Data);
    untimed.read_ms = None;
    assert_eq!(refused(vec![untimed]).status, TileStatus::Unavailable);
}

/// The tile lists the four slowest files, and names each one by its place in the scan when it has no identity.
#[test]
fn the_slowest_files_are_listed_first() {
    let mut untimed = file("untimed", FileKind::Data);
    untimed.read_ms = None;
    let mut files = vec![untimed];
    files.extend(
        [1.0, 5.0, 3.0, 5.0, 2.0]
            .iter()
            .enumerate()
            .map(|(at, average)| reads(&format!("file {at}"), 1_000.0, *average)),
    );
    let tile = storage(&report(files));
    assert_eq!(labels(&tile), ["file 1", "file 3", "file 2", "file 4"]);
    let ids: Vec<_> = tile.items.iter().map(|item| item.id.as_str()).collect();
    assert_eq!(ids, ["file-row-1", "file-row-3", "file-row-2", "file-row-4"]);
}

/// How far the counters reach is said once when it is the same for every file shown.
#[test]
fn the_reach_of_the_counters_is_said_once_or_per_file() {
    let scoped = |name: &str, scope: Option<FileScope>, database: Option<&str>| {
        let mut file = reads(name, 1_000.0, 2.0);
        (file.scope, file.database) = (scope, database.map(Into::into));
        file
    };
    let (server, own) = (Some(FileScope::Server), Some(FileScope::Database));
    let detail = |files: &[FileIo]| storage(&report(files.to_vec())).detail.unwrap();
    assert!(detail(&[scoped("a", server, None)]).contains("whole server"));
    assert!(detail(&[scoped("a", own, None), scoped("b", own, Some("shop"))]).contains("this database"));
    for other in [scoped("a", own, Some("archive")), scoped("a", None, Some("shop"))] {
        let said = detail(&[other]);
        assert!(!said.contains("database") && !said.contains("server"), "{said}");
    }
    let mixed = [scoped("a", server, None), scoped("b", own, None), scoped("c", None, None)];
    let tile = storage(&report(mixed.to_vec()));
    let scopes: Vec<_> = tile.items.iter().map(|item| item.scope).collect();
    assert_eq!(scopes, [Some(MeasurementScope::Server), Some(MeasurementScope::Database), None]);
    assert!(!tile.detail.unwrap().contains("whole server"));
    let alone = storage(&report(vec![scoped("a", server, None)]));
    assert_eq!(alone.items[0].scope, None);
}

#[test]
fn the_period_of_the_counters_is_said_with_what_is_unknown() {
    let since = |resets: &[Option<&str>]| {
        let files = resets.iter().enumerate().map(|(at, reset)| {
            let mut file = reads(&format!("file {at}"), 1_000.0, 2.0);
            file.stats_reset = reset.map(Into::into);
            file
        });
        storage(&report(files.collect())).detail.unwrap()
    };
    let (first, second) = (Some("2026-10-01T10:00:00Z"), Some("2026-10-05T10:00:00Z"));
    assert!(since(&[None]).starts_with("Counting period unknown"));
    assert!(since(&[first, None]).contains("other periods unknown"));
    let once = since(&[first, first]);
    assert!(once.starts_with("Counted since") && !once.contains("unknown"), "{once}");
    assert_eq!(once, since(&[first]), "one date is said once");
    assert!(since(&[first, second]).len() > once.len());
    assert!(!once.contains("disk speed"));
}

fn signal(key: &str, value: f64, unit: SignalUnit) -> Signal {
    Signal::new(key, message!("health.label.whole_server", label = key), value, unit, SignalScope::Now)
}

fn connections_tile(signals: &[Signal], findings: &[Finding<FindingFacts>]) -> Tile {
    connections(ConnectionsTileInput {
        signals: Some(signals),
        server_version: "20.0",
        profile: &NAMES_FILES,
        collector_note: Some("A note.".into()),
        findings: &DashboardFindings::from_findings(findings),
        detail_signal_keys: &["one", "two", "three", "four", "absent"],
    })
}

/// A rate below one a second is said for each minute.
#[test]
fn new_connections_are_said_in_the_unit_that_reads_best() {
    let rate = |value| connections_tile(&[signal(signal_id::NEW_CONNECTIONS, value, SignalUnit::PerSecond)], &[]);
    let metric = |value| {
        let tile = rate(value);
        assert_eq!(tile.status, TileStatus::Info);
        (tile.metrics[0].key.clone(), tile.metrics[0].value, tile.takeaway.contains("a minute"))
    };
    assert_eq!(metric(0.99), ("per-minute".into(), Some(59.0), true));
    assert_eq!(metric(1.0), ("per-second".into(), Some(1.0), false));
    assert_eq!(metric(0.0), ("per-minute".into(), Some(0.0), true));
}

/// The share of connections in use leads the tile only when no rate and no finding does, and isn't said twice.
#[test]
fn the_share_of_connections_in_use_leads_when_nothing_else_can() {
    let used = |unit| signal(signal_id::CONNECTIONS, 40.0, unit);
    let share = connections_tile(&[used(SignalUnit::Percent)], &[]);
    assert!(share.takeaway.contains("40%") && share.items.is_empty() && share.metrics.is_empty());
    let count = connections_tile(&[used(SignalUnit::Count)], &[]);
    assert_eq!(count.takeaway, "No count of new connections in this scan.");
    assert_eq!(count.items.len(), 1);

    let rate = signal(signal_id::NEW_CONNECTIONS, 3.0, SignalUnit::PerSecond);
    let both = connections_tile(&[rate, used(SignalUnit::Percent)], &[]);
    assert!(both.takeaway.contains("3 new connections a second"));
    assert_eq!(both.items.len(), 1);
    let churn = flagged(DashboardSignalSlot::ConnectionChurn, "Clients reconnect.", Severity::Medium);
    let found = connections_tile(&[used(SignalUnit::Percent)], &[churn]);
    assert_eq!((found.status, found.takeaway.as_str()), (TileStatus::Watch, "Clients reconnect."));
    assert_eq!(found.items.len(), 1);

    let none = connections_tile(&[signal("one", 1.0, SignalUnit::Count)], &[]);
    assert_eq!((none.status, none.detail.as_deref()), (TileStatus::Unavailable, Some("A note.")));
}

#[test]
fn a_graded_share_in_use_raises_the_tile() {
    let status = |grade, findings: &[_]| {
        let mut used = signal(signal_id::CONNECTIONS, 40.0, SignalUnit::Percent);
        used.status = grade;
        connections_tile(&[used], findings).status
    };
    assert_eq!(status(SignalStatus::Bad, &[]), TileStatus::Bad);
    assert_eq!(status(SignalStatus::Watch, &[]), TileStatus::Watch);
    assert_eq!(status(SignalStatus::Good, &[]), TileStatus::Info);
    let churn = flagged(DashboardSignalSlot::ConnectionChurn, "Clients reconnect", Severity::High);
    assert_eq!(status(SignalStatus::Watch, &[churn]), TileStatus::Bad);
}

/// The owner's other signals follow in its order, up to four rows.
#[test]
fn the_owners_connection_signals_are_listed_in_its_order() {
    let mut signals: Vec<_> =
        ["four", "three", "two", "one", "other"].iter().map(|key| signal(key, 1.0, SignalUnit::Count)).collect();
    signals.push(signal(signal_id::CONNECTIONS, 1.0, SignalUnit::Count));
    let tile = connections_tile(&signals, &[]);
    let ids: Vec<_> = tile.items.iter().map(|item| item.id.as_str()).collect();
    assert_eq!(ids, [signal_id::CONNECTIONS, "one", "two", "three"]);
}

/// Rows that all count the whole server leave the scope to the tile.
#[test]
fn a_scope_that_every_row_shares_is_said_once() {
    let server = |key: &str| {
        let own = message!("health.label.signal_wait");
        let label = message!("health.label.whole_server", label = own);
        let mut signal = Signal::new(key, label, 1.0, SignalUnit::Count, SignalScope::Now);
        signal.measurement_scope = Some(MeasurementScope::Server);
        signal
    };
    let (rows, scope) = signal_rows(&[server("one"), server("two")]);
    assert_eq!(scope, Some(MeasurementScope::Server));
    assert!(rows.iter().all(|row| row.scope.is_none() && row.label == t!("health.label.signal_wait")), "{rows:?}");
    let (rows, scope) = signal_rows(&[server("one"), signal("two", 1.0, SignalUnit::Count)]);
    assert_eq!((scope, rows[0].scope, rows[1].scope), (None, Some(MeasurementScope::Server), None));
    assert_eq!(signal_rows(&[]), (Vec::new(), None));
}

fn replica(name: &str) -> Replica {
    Replica {
        name: name.into(),
        role: ReplicaRole::Replica,
        condition: ReplicaCondition::Reported,
        state: None,
        sync: None,
        lag_seconds: None,
        lag_bytes: None,
        unsent_bytes: None,
        error: None,
        delay_seconds: None,
        logical: None,
        inactive_seconds: None,
        wal_status: None,
        safe_wal_bytes: None,
        database: None,
    }
}

fn replication_tile(scan: ScanFixture, findings: Vec<Finding<FindingFacts>>) -> Tile {
    let report = Report { scan: scan.admit(), findings };
    replication(&report.readings(), &report.evidence(), TileStatus::Good, "view.dashboard.replication.in_sync")
}

/// A copy's delay is its time behind, then the log it still has to apply, then the engine's own word.
#[test]
fn a_copys_delay_is_said_with_the_best_number_there_is() {
    let mut copy = replica("copy");
    assert_eq!(lag_text(&copy), "in sync");
    copy.state = Some("catchup".into());
    assert_eq!(lag_text(&copy), "catchup");
    copy.lag_bytes = Some(2048.0);
    assert!(lag_text(&copy).ends_with("of log"));
    copy.lag_seconds = Some(90.0);
    assert!(lag_text(&copy).ends_with("behind") && !lag_text(&copy).contains("90"), "{}", lag_text(&copy));
}

#[test]
fn the_copies_furthest_behind_are_listed_first() {
    let copy = |name: &str, seconds, bytes| Replica { lag_seconds: seconds, lag_bytes: bytes, ..replica(name) };
    let copies = vec![
        copy("level", None, None),
        copy("little log", None, Some(1.0)),
        copy("much log", None, Some(2.0)),
        copy("late", Some(5.0), None),
        copy("later", Some(9.0), Some(0.0)),
    ];
    let late = |copies: Vec<Replica>, findings| {
        replication_tile(empty().pressure(|pressure| pressure.replicas = copies), findings)
    };
    let tile = late(copies.clone(), Vec::new());
    let ids: Vec<_> = tile.items.iter().map(|item| item.id.as_str()).collect();
    assert_eq!(ids, ["later", "late", "much log", "little log"]);
    assert_eq!((tile.status, tile.takeaway.contains("5 copies")), (TileStatus::Info, true));

    let mut lagging = flagged(DashboardSignalSlot::ReplicaLag, "A copy is late.", Severity::High);
    lagging.subject.name = "late".into();
    let tile = late(copies, vec![lagging]);
    assert_eq!((tile.status, tile.takeaway.as_str()), (TileStatus::Bad, "A copy is late."));
    let statuses: Vec<_> = tile.items.iter().map(|item| item.status.unwrap()).collect();
    assert_eq!(statuses[..2], [TileStatus::Info, TileStatus::Bad]);

    let roles = [ReplicaRole::Replica, ReplicaRole::ThisServer, ReplicaRole::Slot];
    let tile = late(roles.map(|role| Replica { role, ..replica("copy") }).into(), Vec::new());
    assert_eq!(labels(&tile), ["copy (replica)", "copy (this server)", "copy (slot)"]);
}

#[test]
fn no_copies_and_copies_nobody_could_read_are_told_apart() {
    let in_sync = replication_tile(empty(), Vec::new());
    assert_eq!((in_sync.status, in_sync.takeaway.as_str()), (TileStatus::Good, "in sync"));
    let refused =
        empty().source(culprit_model::coverage::sources::REPLICATION, culprit_model::SourceState::Unavailable);
    let tile = replication_tile(refused, Vec::new());
    assert_eq!(tile.status, TileStatus::Unavailable);
    assert!(tile.detail.unwrap().contains("denied"));
}

#[test]
fn logged_errors_are_graded_by_what_needs_a_change() {
    let error = |title: &str, severity| flagged(DashboardSignalSlot::LoggedErrors, title, severity);
    let tile = |findings: &[_]| logged_errors_tile(7.0, &DashboardFindings::from_findings(findings));
    let quiet = tile(&[]);
    assert_eq!((quiet.status, quiet.metrics[0].value), (TileStatus::Info, Some(7.0)));
    assert!(quiet.takeaway.starts_with("7 SQL error records"));
    let mut told = error("Told", Severity::High);
    told.informational();
    let mixed = tile(&[told.clone(), error("Needs a change", Severity::Medium)]);
    assert_eq!((mixed.status, mixed.takeaway.as_str()), (TileStatus::Watch, "Needs a change"));
    let statuses: Vec<_> = mixed.items.iter().map(|item| item.status.unwrap()).collect();
    assert_eq!(statuses, [TileStatus::Info, TileStatus::Watch]);
    assert_eq!(tile(&vec![told; 5]).items.len(), 4);
}

/// Statements of a thousand runs, each with this many failed runs.
fn failures_tile(failed: &[Option<f64>], findings: Vec<Finding<FindingFacts>>) -> Tile {
    let scan = failed.iter().enumerate().fold(empty(), |scan, (at, failed)| {
        scan.query(&format!("q{at}"), &format!("SELECT c{at} FROM app.orders"), |query| {
            query.costs = Some(culprit_model::workload::QueryCosts { failed: *failed, ..Default::default() });
        })
    });
    failures_of(scan, findings)
}

fn failures_of(scan: ScanFixture, findings: Vec<Finding<FindingFacts>>) -> Tile {
    let report = Report { scan: scan.admit(), findings };
    let fields = report.scan.base().fields();
    let (readings, findings) = (report.readings(), report.evidence());
    failures(FailuresTileInput {
        queries: &readings.queries(fields.workload.as_ref(), true),
        server: &fields.server,
        profile: readings.access.profile(),
        findings: &findings,
    })
}

/// Runs that failed are counted for each statement, or not at all when the engine doesn't count them.
#[test]
fn failed_runs_are_counted_only_where_the_engine_counts_them() {
    assert_eq!(failures_tile(&[None], Vec::new()).status, TileStatus::Unavailable);
    let none = failures_tile(&[None, Some(0.0)], Vec::new());
    assert_eq!((none.status, none.items.len()), (TileStatus::Good, 0));
    let some = failures_tile(&[Some(0.0), Some(2.0), Some(1.0)], Vec::new());
    assert_eq!(some.status, TileStatus::Info);
    assert!(some.takeaway.starts_with("3 runs"), "{}", some.takeaway);
    let ids: Vec<_> = some.items.iter().map(|item| item.id.as_str()).collect();
    assert_eq!(ids, ["q1", "q2"]);
    let numbers: Vec<_> = some.metrics.iter().map(|metric| metric.value.unwrap()).collect();
    assert_eq!(numbers, [2.0, 3.0]);
    assert_eq!(failures_tile(&[Some(1.0); 5], Vec::new()).items.len(), 4);
    let silent = failures_of(empty().with(|fields| fields.workload = None), Vec::new());
    assert_eq!(silent.status, TileStatus::Unavailable);
}

/// Up to four failed runs are counted. Above that, the share of the runs says more.
#[test]
fn failed_runs_are_said_as_a_count_or_a_share() {
    let said = |failed, executions| {
        let scan = empty().query("q", "SELECT id FROM app.orders", |query| {
            query.executions = executions;
            query.costs = Some(culprit_model::workload::QueryCosts { failed: Some(failed), ..Default::default() });
        });
        let row = failures_of(scan, Vec::new()).items.remove(0);
        (row.value.unwrap(), row.share.unwrap())
    };
    assert_eq!(said(4.0, 1_000.0), ("4 of 1.0K runs".into(), 0.004));
    assert_eq!(said(5.0, 10.0), ("50% of runs".into(), 0.5));
    assert_eq!(said(999.0, 1_000.0).0, "every run");
    assert_eq!(said(998.0, 1_000.0).0, "100% of runs");
    assert_eq!(said(4.0, 2.0), ("4 of 4 runs".into(), 1.0), "more failed than were counted");
    assert_eq!(said(6.0, 0.0), ("every run".into(), 1.0));
}

#[test]
fn a_failing_statement_carries_its_finding() {
    let mut failing = flagged(DashboardSignalSlot::FailingQuery, "It fails", Severity::High);
    failing.queries = vec![QueryRef { id: "q1".into(), plan_node: None, note: None }];
    let tile = failures_tile(&[Some(9.0), Some(8.0)], vec![failing.clone()]);
    assert_eq!((tile.status, tile.takeaway.as_str()), (TileStatus::Bad, "It fails."));
    let rows: Vec<_> = tile.items.iter().map(|item| (item.finding_id.is_some(), item.status.unwrap())).collect();
    assert_eq!(rows, [(false, TileStatus::Info), (true, TileStatus::Bad)]);
    failing.informational();
    let told = failures_tile(&[Some(9.0), Some(8.0)], vec![failing]);
    assert_eq!((told.status, told.items[1].status), (TileStatus::Info, Some(TileStatus::Info)));
    assert!(told.items[1].finding_id.is_some());
}

struct Statistics {
    scan: ScanFixture,
    findings: Vec<Finding<FindingFacts>>,
    full: bool,
    locked: &'static [LockedCheckSummary<'static>],
}

fn statistics_of(scan: ScanFixture) -> Statistics {
    Statistics { scan, findings: Vec::new(), full: false, locked: &[] }
}

fn statistics_tile(case: Statistics) -> Tile {
    let report = Report { scan: case.scan.admit(), findings: case.findings };
    let fields = report.scan.base().fields();
    statistics(StatisticsTileInput {
        server: &fields.server,
        workload: fields.workload.as_ref(),
        profile: report.scan.engine().spec(),
        planned_count: 3,
        findings: &report.evidence(),
        locked: case.locked,
        storage_full_warning: case.full.then(|| "Almost full.".into()),
        slow_log_note: Some("From the slow log.".into()),
    })
}

/// A history of less than an hour is thin, unless the reader chose the window.
#[test]
fn a_short_history_is_called_thin() {
    let tile = |hours: Option<f64>, windowed, log: Option<&str>| {
        statistics_tile(statistics_of(empty().workload(|workload| {
            (workload.window_hours, workload.windowed) = (hours, windowed);
            workload.log = log.map(Into::into);
        })))
    };
    let thin = |hours, windowed, log| {
        let tile = tile(hours, windowed, log);
        assert_eq!(tile.status == TileStatus::Watch, tile.takeaway.contains("thin"), "{}", tile.takeaway);
        tile.status == TileStatus::Watch
    };
    assert!(thin(Some(0.99), false, None) && !thin(Some(1.0), false, None));
    assert!(!thin(Some(0.5), true, None), "a chosen window");
    assert!(!thin(None, false, None) && !thin(None, false, Some("Rails")));
    assert!(thin(Some(0.99), true, Some("Rails")) && !thin(Some(1.0), true, Some("Rails")));
    assert_eq!(tile(Some(1.0), false, None).status, TileStatus::Good);
    assert_eq!(tile(Some(5.0), false, None).metrics[2].value, Some(5.0));
    assert!(tile(Some(5.0), true, Some("Rails")).takeaway.starts_with("Over "));
}

/// A finding about how statements are captured, or a store that is almost full, leads the tile.
#[test]
fn what_is_wrong_with_the_capture_leads_the_statistics_tile() {
    let capture = |title: &str, severity| {
        let mut finding = flagged(DashboardSignalSlot::LoggedErrors, title, severity);
        finding.facts.cause = Some(FindingCause::StatisticsCapture);
        finding
    };
    let tile = |findings: &[Finding<FindingFacts>], full| {
        statistics_tile(Statistics { findings: findings.to_vec(), full, ..statistics_of(empty()) })
    };
    let said = |tile: Tile| (tile.status, tile.takeaway);
    assert_eq!(said(tile(&[], true)), (TileStatus::Watch, "Almost full.".into()));
    assert_eq!(said(tile(&[capture("Short", Severity::High)], false)), (TileStatus::Watch, "Short.".into()));
    assert_eq!(said(tile(&[capture("Short", Severity::Medium)], true)).1, "Short.");
    let low = tile(&[capture("Short", Severity::Low)], false);
    assert_eq!((low.status, low.items.len()), (TileStatus::Info, 1));
    assert!(!low.takeaway.contains("Short"));
    assert_eq!(said(tile(&[capture("Short", Severity::Low)], true)), (TileStatus::Watch, "Almost full.".into()));
    let two = [capture("First", Severity::Medium), capture("Second", Severity::Medium)];
    assert_eq!(said(tile(&two, false)).1, "First.");
    let slow_log = |kind| {
        let scan = empty().workload(|workload| workload.kind = kind);
        statistics_tile(statistics_of(scan)).detail
    };
    assert_eq!(slow_log(Some(WorkloadKind::SlowLog)).as_deref(), Some("From the slow log."));
    assert_eq!(slow_log(None), None);
}

/// Without any history the tile says what to turn on. An application's own log isn't something to turn on.
#[test]
fn a_scan_without_history_says_what_to_turn_on() {
    let tile = |missing: &[Capability]| {
        let missing = missing
            .iter()
            .map(|capability| MissingCapability {
                capability: *capability,
                reason: "it is off".into(),
                fix: None,
                action: None,
            })
            .collect();
        statistics_tile(statistics_of(empty().with(|fields| {
            fields.workload = None;
            fields.server.missing = missing;
        })))
    };
    let off = tile(&[Capability::StatementStats, Capability::QueryLog, Capability::Sessions]);
    assert_eq!((off.status, off.items.len()), (TileStatus::Bad, 1));
    assert!(off.takeaway.contains("it is off") && off.detail.unwrap().starts_with("Until they're on"));
    for nothing_to_turn_on in [&[Capability::QueryLog][..], &[Capability::Sessions], &[]] {
        let tile = tile(nothing_to_turn_on);
        assert_eq!((tile.status, tile.items.len()), (TileStatus::Unavailable, 0));
        assert!(tile.detail.unwrap().starts_with("Culprit checks its tables"));
    }
    assert!(!tile(&[Capability::Sessions]).takeaway.contains("it is off"));
}

#[test]
fn locked_checks_are_named_with_what_they_need() {
    static LOCKED: [LockedCheckSummary<'static>; 4] = [
        LockedCheckSummary { title: "One", missing: &[Capability::QueryPlans] },
        LockedCheckSummary { title: "Two", missing: &[Capability::QueryPlans] },
        LockedCheckSummary { title: "Three", missing: &[Capability::QueryPlans] },
        LockedCheckSummary { title: "Four", missing: &[Capability::QueryPlans] },
    ];
    let tile = |locked, kind| {
        let scan = empty().workload(|workload| workload.kind = kind);
        statistics_tile(Statistics { locked, ..statistics_of(scan) })
    };
    assert_eq!(tile(&LOCKED[..0], None).detail, None);
    let said = tile(&LOCKED, None).detail.unwrap();
    assert!(said.starts_with("4 checks are locked") && said.contains("Three") && !said.contains("Four"), "{said}");
    let need = Capability::QueryPlans.label_for_profile(None);
    assert_eq!(said.matches(&need).count(), 1, "{said}");
    let other = tile(&LOCKED, Some(WorkloadKind::SlowLog));
    assert_eq!(other.detail.as_deref(), Some("From the slow log."));
    assert_eq!(other.metrics.last().unwrap().value, Some(4.0));
}
