use super::*;

#[tokio::test]
async fn managed_instance_interval_projection_keeps_exact_totals_and_authenticated_original_clock() {
    let roster = culprit_portable_roster::builtin_roster();
    let catalog = LogicalCatalog::new().unwrap();
    let (source, records) = crate::capture_fixtures::managed_instance_resources::managed_instance_resource_evidence();
    let recovery = crate::capture_fixtures::Recovery::capture(
        "fixture:mi",
        catalog.digest(),
        source.clone(),
        records.clone(),
        90_123,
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
    let values: serde_json::Map<String, serde_json::Value> = schema
        .fields()
        .iter()
        .zip(schema.project(&input).unwrap())
        .map(|(field, value)| (field.name.into(), value))
        .collect();
    assert_eq!(values["NativeSample"]["sample"]["interval"]["io_request"], "9007199254740993");
    assert_eq!(values["NativeSample"]["sample"]["interval"]["storage_space_used_mb"], "9007199254740992.25");
    let decode::Decoded::Record(decoded) = decode::record(&range, batch.stream, &values, &batch.rows[0]).unwrap()
    else {
        panic!()
    };
    assert_eq!(serde_json::to_value(decoded).unwrap(), serde_json::to_value(row).unwrap());
    assert_eq!(values["NativeSample"]["sample"]["engine"], "mssql");
    assert_eq!(values["Metrics"][0]["value"], 12.34);
    assert_eq!(values["Metrics"][0]["describes_subject"], true);
    for (field, value) in [
        ("value", serde_json::json!(0)),
        ("scope", serde_json::json!("database")),
        ("describes_subject", serde_json::json!(false)),
    ] {
        let mut forged = values.clone();
        forged["Metrics"][0][field] = value;
        assert!(decode::record(&range, batch.stream, &forged, &batch.rows[0]).is_err(), "{field}");
    }
    let mut portable = values.clone();
    portable["NativeSample"] = serde_json::Value::Null;
    assert!(decode::record(&range, batch.stream, &portable, &batch.rows[0]).is_err());
    let mut altered = values;
    altered["NativeSample"]["sample"]["interval"]["io_bytes_written"] = serde_json::json!("1");
    assert!(matches!(
        decode::record(&range, batch.stream, &altered, &batch.rows[0]).unwrap(),
        decode::Decoded::Unavailable(EvidenceGapReason::NativeRepresentationRequired)
    ));
}
