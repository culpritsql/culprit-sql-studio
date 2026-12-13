use super::*;
use culprit_core::evidence::Envelope;

use culprit_core::telemetry::ExportedRecord;
use culprit_evidence::delivery::recovery::reopen;
use culprit_protocol::TelemetryStream;

#[tokio::test]
async fn gold_typed_details_developer_columns_and_partial_shared_originals_use_the_existing_proof_projection() {
    let catalog = culprit_store_clickhouse::catalog::SchemaCatalog::new().unwrap();
    let cases = culprit_workspace::capture_fixtures::derived_diagnoses::derived_diagnosis_evidence_cases();
    assert_eq!(cases.len(), 3);
    for (source, records) in cases {
        let recovery = culprit_workspace::capture_fixtures::Recovery::capture(
            "clickhouse:gold-test",
            catalog.digest(),
            source.clone(),
            records.clone(),
            1,
        );
        let range = reopen(&recovery, &recovery.manifest.range_id).await.unwrap();
        assert_eq!(range.manifest().source_queries, 0);
        for record in records {
            let row = ExportedRecord::new(&source, &range.manifest().capture, record).unwrap();
            let schema = catalog.get(row.record.stream()).unwrap();
            let envelope = Envelope::committed(&range, &row.batch_id).unwrap();
            let input = envelope.input(1, &row).unwrap();
            let values = schema.project(&input).unwrap();
            let wire: Value = serde_json::from_slice(&schema.encode(&values).unwrap()).unwrap();
            let returned = schema
                .columns()
                .iter()
                .zip(&values)
                .map(|(column, value)| match column.kind {
                    ScalarType::Timestamp if !value.is_null() => json!(native_timestamp_nanos(value).to_string()),
                    _ => wire[&column.name].clone(),
                })
                .collect::<Vec<_>>();
            assert_eq!(schema.returned_digest(&returned).unwrap(), projection::digest(&values).unwrap());
            let logical = schema.logical_values(&returned).unwrap();
            culprit_workspace::capture_fixtures::derived_diagnoses::assert_derived_projection(&logical, &row.record);
            let column = schema.columns().iter().position(|column| column.name == "Details").unwrap();
            let mut altered = returned.clone();
            altered[column] = json!("{}");
            assert_ne!(schema.returned_digest(&altered).unwrap(), projection::digest(&values).unwrap());
            assert!(
                !culprit_evidence::analytical::semantics::stream_semantics(row.record.stream())
                    .unwrap()
                    .latest_revision
            );
        }
    }
    for stream in [TelemetryStream::DerivedIncidents, TelemetryStream::DerivedFindings, TelemetryStream::DerivedChanges]
    {
        assert!(culprit_evidence::analytical::semantics::stream_semantics(stream).unwrap().current.is_none());
    }
}
