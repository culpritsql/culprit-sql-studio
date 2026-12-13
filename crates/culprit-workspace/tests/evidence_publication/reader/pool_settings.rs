use super::*;
use culprit_protocol::TelemetryStream;
#[tokio::test]
async fn shared_settings_projection_restores_all_nullable_native_fields_and_original_pool_header() {
    let roster = culprit_portable_roster::builtin_roster();
    let catalog = LogicalCatalog::new().unwrap();
    for case in culprit_workspace::capture_fixtures::pool_settings::PoolSettingsCase::ALL {
        let (source, records) = culprit_workspace::capture_fixtures::pool_settings::pool_settings_evidence(case);
        let recovery = culprit_workspace::capture_fixtures::Recovery::capture(
            "fixture:pool-settings",
            catalog.digest(),
            source.clone(),
            records.clone(),
            80_000,
        );
        let range = reopen(&recovery, &recovery.manifest.range_id).await.unwrap();
        assert_eq!(range.manifest().source, source);
        for batch in &range.manifest().batches {
            let schema = catalog.get(batch.stream).unwrap();
            assert_eq!(batch.stream, TelemetryStream::SettingObservations);
            for (index, record) in records.iter().enumerate() {
                let original = ExportedRecord::new_in(
                    &source,
                    &range.manifest().capture,
                    record.clone(),
                    roster.require(&source.target.engine()).unwrap(),
                )
                .unwrap();
                let input = Envelope::committed(&range, &batch.batch_id).unwrap().input(index + 1, &original).unwrap();
                let values = schema
                    .fields()
                    .iter()
                    .zip(schema.project(&input).unwrap())
                    .map(|(field, value)| (field.name.into(), value))
                    .collect();
                let decode::Decoded::Record(decoded) =
                    decode::record(&range, batch.stream, &values, &batch.rows[index]).unwrap()
                else {
                    panic!("exact native Settings representation")
                };
                assert_eq!(decoded.record, *record);
                assert_eq!(decoded.payload_sha256().unwrap(), original.payload_sha256().unwrap());
            }
        }
    }
}
#[tokio::test]
async fn changed_setting_keeps_native_shape_valid_but_cannot_reuse_the_original_row_receipt() {
    let roster = culprit_portable_roster::builtin_roster();
    let catalog = LogicalCatalog::new().unwrap();
    let (source, records) = culprit_workspace::capture_fixtures::pool_settings::pool_settings_evidence(
        culprit_workspace::capture_fixtures::pool_settings::PoolSettingsCase::Exact,
    );
    let recovery = culprit_workspace::capture_fixtures::Recovery::capture(
        "fixture:pool-settings",
        catalog.digest(),
        source.clone(),
        records.clone(),
        80_000,
    );
    let range = reopen(&recovery, &recovery.manifest.range_id).await.unwrap();
    let batch = &range.manifest().batches[0];
    let schema = catalog.get(batch.stream).unwrap();
    let row = ExportedRecord::new_in(
        &source,
        &range.manifest().capture,
        records[0].clone(),
        roster.require(&source.target.engine()).unwrap(),
    )
    .unwrap();
    let input = Envelope::committed(&range, &batch.batch_id).unwrap().input(1, &row).unwrap();
    let mut values: serde_json::Map<String, serde_json::Value> = schema
        .fields()
        .iter()
        .zip(schema.project(&input).unwrap())
        .map(|(field, value)| (field.name.into(), value))
        .collect();
    values.insert("ConfiguredValue".into(), serde_json::json!("1"));
    assert!(matches!(
        decode::record(&range, batch.stream, &values, &batch.rows[0]).unwrap(),
        decode::Decoded::Unavailable(EvidenceGapReason::NativeRepresentationRequired)
    ));
}
