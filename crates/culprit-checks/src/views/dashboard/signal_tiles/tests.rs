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
