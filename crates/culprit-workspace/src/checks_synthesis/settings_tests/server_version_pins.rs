use super::*;
use culprit_postgres_knowledge::secondary_recovery::postgres_activity_epoch;
use culprit_protocol::SourcePartition;

#[tokio::test]
async fn retained_settings_keep_the_native_version_and_project_the_legacy_patch_version() {
    let (mut source, records) = crate::capture_fixtures::settings_findings::settings_finding_evidence(Case::Disabled);
    let SourceObservation::Snapshot {
        header: Some(SnapshotCaptureHeader::Acquisition { execution, settings_context: Some(settings) }),
        ..
    } = &mut source.observation
    else {
        panic!("settings fixture must have an acquisition header");
    };
    settings.version = "90624".into();
    let SourcePartition::InstanceLocal { epoch, .. } = &mut execution.partition else {
        panic!("settings fixture must have a qualified local owner");
    };
    *epoch = Some(postgres_activity_epoch("7", "2019-01-01T00:00:00Z", 90624));

    let capture = read(source, records, EvidenceFamily::SettingObservations).await;
    let original = capture.verified_original().unwrap();
    let retained = crate::collected_evidence::settings::analyze_settings_original_in(
        &original,
        &culprit_core::analysis::Pipeline::builtin(),
        crate::fixture_admission::fixture_roster(),
    )
    .unwrap();
    let snapshot = &retained.report.snapshot;
    assert_eq!(snapshot.server.version, "9.6.24");
    assert_eq!(snapshot.server.product, "PostgreSQL 9.6.24");
    assert_eq!(culprit_postgres_knowledge::facts::scan::settings(snapshot).unwrap().settings_context.version, "90624");
}
