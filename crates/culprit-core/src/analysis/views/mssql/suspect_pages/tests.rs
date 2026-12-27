use crate::{SnapshotDraft as Snapshot, test_support::scanned_labels};
use culprit_model::time::SourceContinuity;
use culprit_model::{Counter, DatabaseIdentity, UtcInstant};
use culprit_model::{GenericSection, Result, t};
use culprit_mssql::own_reports::MssqlReportKind;
use culprit_mssql::suspect_pages::{self, READ, SuspectPageRow, SuspectPagesRead, SuspectPagesScope, sample};
use culprit_protocol::{CapturedReadFields, CollectionDescriptionFields, ObservationFrame};

fn read(active: &str, total: &str) -> SuspectPagesRead {
    let identity =
        DatabaseIdentity::server(culprit_portable_roster::engine_ids::MSSQL, "sample", "fixture.invalid", 1433, None);
    read_of(identity, active, total)
}

/// What a scan of this database reads.
pub(crate) fn read_of(identity: DatabaseIdentity, active: &str, total: &str) -> SuspectPagesRead {
    let point = sample(
        SuspectPageRow {
            database: identity.database.clone(),
            native_database_id: 7,
            database_writable: Some(true),
            active_rows: Counter::parse(active).unwrap(),
            retained_rows: Counter::parse(total).unwrap(),
            last_reported_time_without_offset: None,
            pages: Vec::new(),
        },
        UtcInstant::parse("2020-01-01T00:00:00.5000000Z").unwrap(),
    )
    .unwrap();
    CapturedReadFields {
        description: CollectionDescriptionFields {
            target: identity.clone().into(),
            partition: culprit_protocol::SourcePartition::Target,
            source: READ.source_id(),
            continuity: SourceContinuity::Unverified,
            scope: SuspectPagesScope::Scan { database_writable: Some(true) },
            observation: ObservationFrame::Snapshot {
                observed_from: UtcInstant::parse("2020-01-01T00:00:00Z").unwrap(),
                observed_until: UtcInstant::parse("2020-01-01T00:00:01Z").unwrap(),
                records: 1,
                sources: vec![culprit_model::StateSourceCoverage::collected(READ.source.name.into(), 1)],
            },
        },
        read_complete: true,
        rows: vec![point],
    }
}

fn explain(read: &SuspectPagesRead) -> Result<GenericSection> {
    let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
    snapshot.identity = None;
    snapshot.server.database = "sample".into();
    snapshot.taken_at = "2020-01-01T00:00:01Z".into();
    suspect_pages::from_scan(snapshot.section_origin()?, &snapshot.server.database, read)
}

fn text(report: &GenericSection, key: &str) -> Option<String> {
    report.value(key).map(culprit_model::SectionCell::shown)
}

#[test]
fn repaired_history_and_known_zero_remain_recorded_counts_without_an_integrity_verdict() {
    for (active, total) in [("0", "0"), ("0", "3"), ("2", "4")] {
        let report = explain(&read(active, total)).unwrap();
        assert_eq!(text(&report, "active_rows").as_deref(), Some(active));
        assert_eq!(text(&report, "retained_rows").as_deref(), Some(total));
        assert_eq!(report.header.observed_rows, Some(1));
        assert!(report.header.limitations.iter().any(|limit| limit.to_string() == t!("view.suspect_pages.limit.zero")));
        assert!(
            report
                .header
                .limitations
                .iter()
                .any(|limit| limit.to_string() == t!("view.suspect_pages.limit.incarnation"))
        );
        assert!(report.value("last_active_at").is_none());
    }
}
#[test]
fn denied_unsupported_partial_and_missing_bodies_do_not_become_empty_healthy_history() {
    for code in [culprit_model::error::ErrorCode::PermissionDenied, culprit_model::error::ErrorCode::Unsupported] {
        let mut read = read("0", "0");
        read.rows.clear();
        let ObservationFrame::Snapshot { records, sources, .. } = &mut read.description.observation else {
            unreachable!()
        };
        *records = 0;
        sources[0] = culprit_model::StateSourceCoverage::unavailable(READ.source.name.into(), code, None);
        let report = explain(&read).unwrap();
        assert_eq!(report.header.status, culprit_model::SectionStatus::Unavailable);
        assert!(report.value("retained_rows").is_none());
        assert!(report.value("active_rows").is_none());
        assert_eq!(report.header.observed_rows, None);
        assert_eq!(report.header.unavailable_reasons.len(), 1);
    }
    let mut read = read("2", "4");
    let ObservationFrame::Snapshot { sources, .. } = &mut read.description.observation else { unreachable!() };
    sources[0].complete_scope = false;
    sources[0].state = culprit_model::SourceState::Partial;
    let report = explain(&read).unwrap();
    assert_eq!(text(&report, "retained_rows").as_deref(), Some("4"));
    assert_eq!(report.header.status, culprit_model::SectionStatus::Partial);
    assert!(report.header.limitations.iter().any(|limit| limit.to_string() == t!("view.suspect_pages.limit.read")));
    read.rows.clear();
    read.read_complete = false;
    let report = explain(&read).unwrap();
    assert!(report.value("retained_rows").is_none());
    assert_eq!(report.header.status, culprit_model::SectionStatus::Partial);
}
#[test]
fn foreign_scan_or_unavailable_original_source_never_reuses_a_positive_point() {
    let mut scan: Snapshot =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
            .unwrap();
    scan.sources.clear();
    scan.identity = None;
    scan.server.database = "sample".into();
    scan.mssql_mut().unwrap().suspect_pages = Some(read("0", "3"));
    assert!(scanned_labels(MssqlReportKind::SuspectPages, &scan).unwrap().is_some());
    scan.record_unavailable_evidence(
        culprit_mssql::suspect_pages::SOURCE,
        culprit_model::message!("view.suspect_pages.invalid"),
    );
    assert!(scanned_labels(MssqlReportKind::SuspectPages, &scan).is_err());
    scan.sources.clear();
    let database = scan.server.database.clone();
    scan.server.database = "another-database".into();
    assert!(scanned_labels(MssqlReportKind::SuspectPages, &scan).is_err());
    scan.server.database = database;
    scan.server.engine = culprit_portable_roster::engine_ids::POSTGRES;
    assert!(scanned_labels(MssqlReportKind::SuspectPages, &scan).is_err());
}

#[test]
fn coverage_only_suspect_pages_belong_to_sql_server() {
    let mut sql_server: Snapshot =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
            .unwrap();
    let mut postgres: Snapshot =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/postgres-demo.json")))
            .unwrap();
    for snapshot in [&mut sql_server, &mut postgres] {
        snapshot.record_unavailable_evidence(
            culprit_mssql::suspect_pages::SOURCE,
            culprit_model::message!("engine.collected_analysis.not_captured"),
        );
    }

    let native = scanned_labels(MssqlReportKind::SuspectPages, &sql_server).unwrap().unwrap();
    assert_eq!(native.header.status, culprit_model::SectionStatus::Unavailable);
    assert_eq!(native.header.unavailable_reasons[0].message.to_string(), t!("engine.collected_analysis.not_captured"));
    assert!(native.body.values.is_empty());

    let roster = culprit_portable_roster::builtin_roster();
    let postgres_owner = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
    let report = crate::analysis::Pipeline::builtin().run_admitted(postgres, &roster, postgres_owner).unwrap();
    assert!(report.snapshot.sources.iter().any(|source| source.source == culprit_mssql::suspect_pages::SOURCE));
    assert!(
        report.section(suspect_pages::SOURCE).is_none(),
        "foreign suspect-page section: {}",
        serde_json::to_string(&report.sections).unwrap()
    );
}
