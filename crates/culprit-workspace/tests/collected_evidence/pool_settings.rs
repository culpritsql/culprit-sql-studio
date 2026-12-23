use super::fixture::{Fixture, section};
use super::*;
use crate::capture_fixtures::pool_settings::PoolSettingsCase;
use crate::capture_fixtures::pool_settings::pool_settings_evidence;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::original_projection::state::reports::SnapshotEvidence;
use culprit_model::{SectionCell, SectionStatus};
use culprit_mssql_portable::capture::LabelledSection;
use culprit_protocol::{CollectionTarget, TelemetryStream};
const FAMILY: &[EvidenceFamily] = &[EvidenceFamily::SettingObservations];
#[tokio::test]
async fn recorded_pool_settings_reuse_original_projection_scope_clocks_nulls_and_pure_meaning() {
    for case in PoolSettingsCase::ALL {
        let (source, rows) = pool_settings_evidence(case);
        let fixture = Fixture::new(source.clone(), rows.clone()).await;
        let opened = fixture.recovery_object_reads();
        let capture = fixture.read_families(FAMILY).await;
        let analysis = section(&capture, LabelledSection::PoolSettings).unwrap();
        assert_eq!(analysis.context.source, source);
        let observations = rows
            .iter()
            .map(|row| {
                let TelemetryRecord::Setting(row) = row else { panic!() };
                row
            })
            .collect::<Vec<_>>();
        let expected = culprit_core::analysis::labelled::explain_recorded(
            LabelledSection::PoolSettings,
            SnapshotEvidence { source: &source, observations: &observations, read_complete: true },
        )
        .unwrap();
        assert_eq!(serde_json::to_value(&analysis.report).unwrap(), serde_json::to_value(expected).unwrap());
        let coverage = &source.observation.snapshot().unwrap().sources[0];
        assert_eq!(analysis.report.header.sources[0].state, Some(coverage.state));
        assert_eq!(analysis.report.header.provenance.database.as_ref(), source.target.database());
        assert_eq!(fixture.recovery_object_reads(), opened);
        if matches!(case, PoolSettingsCase::Denied | PoolSettingsCase::MissingLayout) {
            assert_eq!(analysis.report.header.status, SectionStatus::Unavailable);
            assert_eq!(analysis.report.value("member_database"), None);
            assert_eq!(analysis.report.value("min_cpu"), None);
        } else {
            assert_eq!(analysis.report.value("source_rows").unwrap().shown(), coverage.records.to_string());
            assert_eq!(analysis.report.value("member_database").unwrap().shown(), "recorded-member");
            assert_eq!(
                analysis.report.value("elastic_pool").is_some(),
                !matches!(
                    case,
                    PoolSettingsCase::SingleDatabase
                        | PoolSettingsCase::MembershipDenied
                        | PoolSettingsCase::MembershipUnavailable
                )
            );
        }
        if case == PoolSettingsCase::Exact {
            assert_eq!(analysis.report.value("min_cpu").unwrap().shown(), culprit_model::format::percent(0.0));
            assert_eq!(analysis.report.value("min_memory"), Some(&SectionCell::Missing));
        }
        let value = serde_json::to_string(&analysis.report).unwrap();
        if matches!(source.target, CollectionTarget::Shared(_)) {
            assert!(!value.contains("11111111-1111-1111-1111-111111111111"));
        }
        assert!(!value.contains("logical_database_guid"));
    }
}
#[tokio::test]
async fn absent_archive_row_keeps_original_pool_population_and_current_point_without_a_substitute_or_zero() {
    let (source, rows) = pool_settings_evidence(PoolSettingsCase::Exact);
    let fixture = Fixture::new(source.clone(), rows).await;
    fixture.remove_first_row(TelemetryStream::SettingObservations);
    let capture = fixture.read_families(FAMILY).await;
    let report = section(&capture, LabelledSection::PoolSettings).unwrap().report;
    assert_eq!(report.value("source_rows").unwrap().shown(), "6");
    assert_eq!(report.header.observed_rows, Some(5));
    assert_eq!(report.header.status, SectionStatus::Partial);
    assert_eq!(report.value("min_cpu"), None);
    assert_eq!(report.value("observed_at").unwrap().shown(), "2026-11-01T00:00:02Z");
    assert_eq!(capture.source(), &source);
}
#[tokio::test]
async fn unrelated_operational_capture_cannot_supply_a_pool_settings_header_or_body() {
    let (source, rows) = crate::capture_fixtures::database_properties::database_properties_evidence(
        crate::capture_fixtures::database_properties::DatabasePropertiesCase::Exact,
    );
    let fixture = Fixture::new(source, rows).await;
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    assert!(section(&capture, LabelledSection::PoolSettings).is_err());
}
