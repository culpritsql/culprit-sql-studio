use super::*;
use culprit_model::plan::{DefinitionPayload, REDACTION_VERSION};

#[tokio::test]
async fn cached_grant_facts_use_the_shared_payload_inventory_decoder_and_original_native_receipts() {
    let roster = culprit_portable_roster::builtin_roster();
    let catalog = LogicalCatalog::new().unwrap();
    for (_, source, records) in crate::capture_fixtures::statement_grants::statement_grant_evidence_cases() {
        let recovery = crate::capture_fixtures::Recovery::capture(
            "fixture:test",
            catalog.digest(),
            source,
            records.clone(),
            190_000,
        );
        let range = reopen(&recovery, &recovery.manifest.range_id).await.unwrap();
        for batch in &range.manifest().batches {
            let schema = catalog.get(batch.stream).unwrap();
            for (index, record) in records.iter().enumerate() {
                let row = ExportedRecord::new_in(
                    &range.manifest().source,
                    &range.manifest().capture,
                    record.clone(),
                    roster.require(&range.manifest().source.target.engine()).unwrap(),
                )
                .unwrap();
                let fields = row.record.definition_payloads().collect::<Vec<_>>();
                assert_eq!(fields.len(), 1);
                assert_eq!(fields[0].pointer, "/record/data/body/data/fact/data/statement");
                let input = Envelope::committed(&range, &batch.batch_id).unwrap().input(index + 1, &row).unwrap();
                let statement = &input.get("Details").unwrap()["statement"];
                assert_eq!(statement["pointer"], serde_json::json!(fields[0].pointer));
                assert_eq!(statement, &input.get("DefinitionPayloads").unwrap()[0]);
                assert!(statement.get("text").is_none());
                let values = schema
                    .fields()
                    .iter()
                    .zip(schema.project(&input).unwrap())
                    .map(|(field, value)| (field.name.into(), value))
                    .collect();
                let decode::Decoded::Record(decoded) =
                    decode::record(&range, batch.stream, &values, &batch.rows[index]).unwrap()
                else {
                    panic!("complete native grant payload")
                };
                assert_eq!(*decoded, row);
            }
        }
    }
}

#[tokio::test]
async fn cached_grant_text_is_redacted_at_export_and_utf8_previews_cannot_masquerade_as_complete_native_sql() {
    let roster = culprit_portable_roster::builtin_roster();
    let catalog = LogicalCatalog::new().unwrap();
    let (source, mut records) = crate::capture_fixtures::statement_grants::statement_grant_evidence(
        crate::capture_fixtures::statement_grants::StatementGrantCase::Complete,
    );
    let TelemetryRecord::Operational(observation) = &mut records[0] else { panic!() };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
        culprit_core::facts::MssqlFact::MssqlStatementGrants(grant),
    )) = &mut observation.body
    else {
        panic!()
    };
    let text = "SELECT value FROM dbo.grant_input WHERE id=9264".to_string();
    grant.statement = DefinitionPayload::Available {
        sha256: culprit_model::Digest::sha256(text.as_bytes()),
        text,
        redaction_version: REDACTION_VERSION,
        recompile_on_execution: None,
        cut_by_source: false,
    };
    let recovery =
        crate::capture_fixtures::Recovery::capture("fixture:test", catalog.digest(), source, records.clone(), 190_001);
    let range = reopen(&recovery, &recovery.manifest.range_id).await.unwrap();
    let row = ExportedRecord::new_in(
        &range.manifest().source,
        &range.manifest().capture,
        records[0].clone(),
        roster.require(&range.manifest().source.target.engine()).unwrap(),
    )
    .unwrap();
    assert!(!serde_json::to_string(&row.record).unwrap().contains("9264"));
    let (source, records) = crate::capture_fixtures::statement_grants::statement_grant_evidence(
        crate::capture_fixtures::statement_grants::StatementGrantCase::LargeStatement,
    );
    let recovery =
        crate::capture_fixtures::Recovery::capture("fixture:test", catalog.digest(), source, records.clone(), 190_002);
    let range = reopen(&recovery, &recovery.manifest.range_id).await.unwrap();
    let batch = &range.manifest().batches[0];
    let row = ExportedRecord::new_in(
        &range.manifest().source,
        &range.manifest().capture,
        records[0].clone(),
        roster.require(&range.manifest().source.target.engine()).unwrap(),
    )
    .unwrap();
    let schema = catalog.get(batch.stream).unwrap();
    let input = Envelope::committed(&range, &batch.batch_id).unwrap().input(1, &row).unwrap();
    let mut values: serde_json::Map<_, _> = schema
        .fields()
        .iter()
        .zip(schema.project(&input).unwrap())
        .map(|(field, value)| (field.name.into(), value))
        .collect();
    assert!(matches!(
        decode::record(&range, batch.stream, &values, &batch.rows[0]).unwrap(),
        decode::Decoded::Unavailable(EvidenceGapReason::DetailInRecovery)
    ));
    values.get_mut("DefinitionPayloads").unwrap()[0]["pointer"] =
        serde_json::json!("/record/data/body/data/fact/data/not-the-statement");
    assert!(decode::record(&range, batch.stream, &values, &batch.rows[0]).is_err());
}
