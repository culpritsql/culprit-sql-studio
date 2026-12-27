use super::*;
pub async fn canonical_output_blocking_keeps_native_point_roster_generations_and_context_without_native_reopening<
    H: StoreEvidenceHarness,
>() {
    use crate::capture_fixtures::output_blocking::OutputBlockingCaseFixture as Case;
    for case in [
        Case::Mssql,
        Case::PgRelation,
        Case::PgSessionOnly,
        Case::MissingSql,
        Case::Mars,
        Case::UnknownRoster,
        Case::Parallel,
        Case::OwnerPrefix,
    ] {
        let fixture_data = crate::capture_fixtures::output_blocking::output_blocking_fixture(case);
        let source = fixture_data.source;
        let records = fixture_data.records;
        let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
        fixture.reply_families(&[EvidenceFamily::ActivityObservations], 1);
        let capture = fixture
            .reader()
            .read_capture(
                &fixture.range,
                &[EvidenceFamily::ActivityObservations],
                EvidenceReadBudget {
                    page_rows: 1,
                    recovery_payloads: Some(RecoveryPayloadBudget::default()),
                    ..Default::default()
                },
                Some(fixture.recovery.as_ref()),
            )
            .await
            .unwrap();
        assert!(capture.is_read_complete(), "{case:?}: {:?}", capture.gaps());
        assert_eq!(capture.source(), &source);
        assert_eq!(capture.records().len(), records.len());
        for (expected, actual) in records.iter().zip(capture.records()) {
            assert_eq!(expected, &actual.row().record);
        }
        if case == Case::MissingSql {
            use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
            assert!(capture.records().iter().any(|entry| {
                matches!(&entry.row().record, TelemetryRecord::Activity(owner)
                    if matches!(owner.statement, DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted })
                        && owner.statement_maintenance.is_none())
            }));
        }
        assert!(!serde_json::to_string(&capture).unwrap().contains("output-lock-private-canary"));
    }
}
