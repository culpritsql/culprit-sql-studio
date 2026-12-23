use crate::Report;
use culprit_model::reports::dashboard::TileStatus;
use culprit_model::resources::{FileIoContext, FileScope, FileWriteOperation};
use culprit_model::{
    FileKind, Severity,
    resources::{FileIo, IoAccounting},
    t,
};

fn storage(report: &Report) -> culprit_model::reports::dashboard::Tile {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let source = crate::ResolvedReport::resolve(report, &roster).unwrap();
    let readings = super::readings(&report.snapshot, source.snapshot().access());
    readings.storage(
        &super::finding_evidence(&report.findings),
        culprit_model::resources::StorageIdentities::new(
            &report.snapshot.server.database,
            report.snapshot.redaction_stamps.as_ref(),
        ),
    )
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

fn report(files: Vec<FileIo>) -> Report {
    let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
    snapshot.server.database = "shop".into();
    snapshot.bind_identity(culprit_model::identity::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::MSSQL,
        "shop",
        "fixture.invalid",
        1433,
        None,
    ));
    snapshot.pressure.get_or_insert_default().files = files;
    let mut report = {
        let roster = culprit_portable_roster::builtin_subset(&[snapshot.server.engine.clone()]).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    report.findings.clear();
    report
}

fn storage_report(files: Vec<FileIo>, flagged: &[&FileIo]) -> Report {
    use crate::analysis::support::{finding, subject};
    use culprit_model::finding::{Category, SubjectKind};

    let mut report = report(files);
    report.snapshot.redaction_stamps = Some(culprit_model::resources::StorageIdentities::fixture_stamps(
        &report.snapshot.server.database,
        &report.snapshot.pressure.as_ref().unwrap().files,
    ));
    let mut finding =
        finding("slow-storage", "fixture", Category::Configuration, subject(SubjectKind::Database, "shop"));
    finding.facts.signal_slot = Some(culprit_model::finding::DashboardSignalSlot::SlowStorage);
    finding.severity = Severity::High;
    finding.facts.storage_files = flagged.iter().map(|file| file.reference()).collect();
    report.findings.push(finding);
    report
}

fn bound_file() -> FileIo {
    let mut file = file("data", FileKind::Data);
    file.name_token = Some(culprit_model::RedactionToken::parse(&format!("redacted-{}", "a".repeat(64))).unwrap());
    file
}

#[test]
fn the_summary_carries_the_storage_tiles_sentence() {
    let quick =
        |reads: f64, read_ms: Option<f64>| FileIo { reads, read_ms, writes: 0.0, ..file("data", FileKind::Data) };
    let native = FileIo {
        context: FileIoContext { read: IoAccounting::CachePage, ..FileIoContext::STORAGE },
        ..file("cache", FileKind::Data)
    };
    let slow = bound_file();
    let mut flagged = storage_report(vec![slow.clone()], &[&slow]);
    flagged.findings[0].title = "Reads take 900 ms".into();
    let reading = |report: &Report| {
        let roster = culprit_portable_roster::builtin_roster();
        let source = crate::ResolvedReport::resolve(report, &roster).unwrap();
        crate::analysis::summarize_in(&report.snapshot, &report.findings, source.snapshot().access()).storage
    };
    for (report, status, text) in [
        (report(vec![quick(200.0, Some(400.0))]), TileStatus::Info, t!("view.dashboard.storage.too_little")),
        (
            report(vec![quick(1_000.0, Some(2_000.0))]),
            TileStatus::Info,
            t!("view.dashboard.storage.averages_read", read = "2 ms"),
        ),
        (report(vec![quick(1_000.0, None)]), TileStatus::Unavailable, t!("view.dashboard.storage.none")),
        (
            report(vec![file("data", FileKind::Data), native]),
            TileStatus::Info,
            t!("view.dashboard.storage.highest", file = "data", value = "1 ms per read"),
        ),
        (flagged, TileStatus::Bad, "Reads take 900 ms.".into()),
    ] {
        let said = reading(&report).unwrap();
        assert_eq!((said.status, said.text.as_str()), (status, text.as_str()));
        let tile = storage(&report);
        assert_eq!((tile.status, tile.takeaway), (status, text));
    }
    assert_eq!(reading(&report(Vec::new())), None);
}

#[test]
fn the_previous_io_fixture_is_refused_when_the_snapshot_keeps_its_old_database_identity() {
    let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
    snapshot.server.database = "shop".into();
    snapshot.pressure.get_or_insert_default().files = vec![file("data", FileKind::Data)];
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    assert_eq!(
        crate::ResolvedSnapshot::resolve(&snapshot, &roster).err(),
        Some(culprit_model::EngineRefusal::InvalidSource),
    );
}
