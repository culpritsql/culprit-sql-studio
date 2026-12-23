use super::fixture::{Fixture, section};
use crate::capture_fixtures::assert_operational_capture;
use crate::capture_fixtures::configured_log_rates::configured_log_rate_evidence_cases;
use culprit_core::{SnapshotDraft as Snapshot, telemetry::*};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::EvidenceGapReason;
use culprit_model::{SectionCell, SectionStatus};
use culprit_mssql::resources::log_rates::ConfiguredLogRateRead;
use culprit_mssql_portable::capture::LabelledSection;
use culprit_protocol::TelemetryStream;

const FAMILIES: &[EvidenceFamily] = &[EvidenceFamily::OperationalSamples];

/// The limits of the workload group, the resource pool and the instance.
fn limits(report: &culprit_model::GenericSection) -> Vec<Option<String>> {
    let cells = report.body.entries.iter().map(|entry| entry.value("bytes_per_second").unwrap());
    cells.map(|cell| (*cell != SectionCell::Missing).then(|| cell.shown())).collect()
}

#[tokio::test]
async fn original_configuration_points_use_the_pure_view_without_extra_recovery_reads_or_losing_other_sources() {
    for (source, rows) in configured_log_rate_evidence_cases() {
        let fixture = Fixture::new(source.clone(), rows.clone()).await;
        let opened = fixture.recovery_object_reads();
        let capture = fixture.read_families(FAMILIES).await;
        assert_operational_capture(&capture, &source, &rows);
        let analysis = section(&capture, LabelledSection::ConfiguredLogRates).unwrap();
        let point = rows.iter().find_map(|row| match row {
            TelemetryRecord::Operational(culprit_core::Observation {
                body:
                    culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                        culprit_core::facts::MssqlFact::ConfiguredLogRateLimits(point),
                    )),
                ..
            }) => Some(point.as_ref()),
            _ => None,
        });
        let read =
            ConfiguredLogRateRead::from_rows(&source, rows.iter().map(|record| record.operational().unwrap()), true)
                .unwrap();
        assert_eq!(read.observation.as_deref(), point);
        let expected = culprit_mssql::configured_log_rates::explain(&read, true).unwrap();
        assert_eq!(serde_json::to_value(&analysis.report).unwrap(), serde_json::to_value(expected).unwrap());
        assert_eq!(
            analysis.context.source.observation.snapshot().unwrap().sources.len(),
            source.observation.snapshot().unwrap().sources.len()
        );
        assert_eq!(fixture.recovery_object_reads(), opened);
        assert_eq!(capture.metrics().recovery_objects, 0);
        if let Some(point) = read.observation {
            assert_eq!(
                limits(&analysis.report),
                [
                    point.workload_group_bytes_per_second,
                    point.resource_pool_bytes_per_second,
                    point.instance_bytes_per_second,
                ]
                .map(|limit| limit.map(String::from))
            );
        }
    }
}

#[tokio::test]
async fn registered_configuration_reports_keep_unrelated_rows_but_cannot_select_an_absent_neighbor() {
    use culprit_core::local_capture_analysis::{MssqlCaptureAnalysis, MssqlSnapshotReport};
    use culprit_core::{LocalCaptureAnalysisKind, LocalSnapshotReport};
    use culprit_workspace::collected_resources;

    let roster = culprit_portable_roster::builtin_roster();
    for (source, rows) in configured_log_rate_evidence_cases() {
        let header = source.observation.snapshot().unwrap();
        assert_eq!(header.sources.len(), 2);
        let fixture = Fixture::new(source, rows.clone()).await;
        let capture = fixture.read_families(FAMILIES).await;
        let read = |kind| {
            collected_resources::explain_operational_in(&capture, LocalCaptureAnalysisKind::Mssql(kind), &roster)
        };
        let (context, report) = read(MssqlCaptureAnalysis::Section(LabelledSection::ConfiguredLogRates)).unwrap();
        let LocalSnapshotReport::Mssql(MssqlSnapshotReport::Section {
            section: LabelledSection::ConfiguredLogRates,
            report: registered,
        }) = report
        else {
            panic!("expected configured log rates");
        };
        let direct = section(&capture, LabelledSection::ConfiguredLogRates).unwrap();
        assert_eq!(context.records.len(), rows.len());
        assert_eq!(serde_json::to_value(registered).unwrap(), serde_json::to_value(direct.report).unwrap());
        assert_eq!(serde_json::to_value(context).unwrap(), serde_json::to_value(direct.context).unwrap());
        assert!(read(MssqlCaptureAnalysis::DatabaseProperties).is_err());
        assert!(collected_resources::database_properties_in(&capture, &roster).is_err());
        assert!(read(MssqlCaptureAnalysis::Section(LabelledSection::TempdbMetadataMemory)).is_err());
        assert!(section(&capture, LabelledSection::TempdbMetadataMemory).is_err());
    }
}

#[tokio::test]
async fn missing_configuration_body_retains_original_source_counts_and_never_becomes_healthy_emptiness() {
    let (source, rows) = configured_log_rate_evidence_cases().remove(0);
    let fixture = Fixture::new(source.clone(), rows).await;
    let opened = fixture.recovery_object_reads();
    fixture.remove_first_row(TelemetryStream::OperationalSamples);
    let capture = fixture.read_families(FAMILIES).await;
    assert!(capture.gaps().iter().any(|gap| gap.reason == EvidenceGapReason::MissingRows));
    let analysis = section(&capture, LabelledSection::ConfiguredLogRates).unwrap();
    assert_eq!(analysis.report.value("source_rows").unwrap().shown(), "1");
    assert_eq!(analysis.report.header.observed_rows, Some(0));
    assert!(analysis.report.body.entries.is_empty());
    assert_eq!(analysis.report.header.status, SectionStatus::Partial);
    assert_eq!(analysis.context.source.observation.snapshot().unwrap().sources.len(), 2);
    assert_eq!(fixture.recovery_object_reads(), opened);
}

#[test]
fn a_report_shows_the_exact_configured_limits_only_when_the_scan_has_them() {
    let (source, rows) = configured_log_rate_evidence_cases().remove(0);
    let TelemetryRecord::Operational(culprit_core::Observation {
        body:
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::ConfiguredLogRateLimits(point),
            )),
        ..
    }) = &rows[0]
    else {
        panic!("the first shared case retains a native configuration point")
    };
    let read = ConfiguredLogRateRead::from_rows(&source, rows.iter().map(|record| record.operational().unwrap()), true)
        .unwrap();
    assert_eq!(read.observation.as_ref(), Some(point));
    let database = source.target.database().unwrap();
    let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    snapshot.server.database = database.database.clone();
    snapshot.bind_identity(database.clone());
    snapshot.pressure.get_or_insert_with(Default::default).native.configured_log_rates = None;
    let absent = {
        let snapshot = snapshot.clone();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert!(absent.sections.section("configured_log_rates").is_none());

    snapshot.pressure.as_mut().unwrap().native.configured_log_rates = Some(Box::new(read));
    let present = {
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let shown = present.sections.section("configured_log_rates").unwrap();
    assert_eq!(limits(shown)[..2], [Some("9007199254740993".into()), Some("0".into())]);
    let display = serde_json::to_value(culprit_workspace::reports::display(&present)).unwrap();
    let sections = display["sections"].as_array().unwrap();
    let shown = culprit_core::ReportSection::Generic(Box::new(shown.clone()));
    assert!(sections.contains(&serde_json::to_value(shown).unwrap()));
}
