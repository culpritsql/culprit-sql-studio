use super::*;
use culprit_model::Counter;
use culprit_model::error_detail::DeliveryProblem;
use culprit_postgres_knowledge::transaction_metadata::{
    MAX_TRANSACTION_METADATA_OBSERVATIONS, TransactionMetadataWait,
};
use culprit_postgres_portable::capture::PostgresQuestion;
use culprit_protocol::TelemetryStream;
pub async fn original_transaction_metadata_uses_the_same_canonical_decoder_for_native_flags_resets_scope_sql_and_partial_or_empty_sources<
    H: StoreEvidenceHarness,
>() {
    for case in crate::capture_fixtures::transaction_metadata::TransactionMetadataCase::ALL {
        let (source, records) = crate::capture_fixtures::transaction_metadata::transaction_metadata_evidence(*case);
        let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
        *fixture.recovery.fault.lock().unwrap() = Fault::None;
        fixture.reply_families(&[EvidenceFamily::OperationalSamples], 1);
        let capture = fixture
            .reader()
            .read_capture(
                &fixture.range,
                &[EvidenceFamily::OperationalSamples],
                EvidenceReadBudget {
                    page_rows: 1,
                    recovery_payloads: Some(RecoveryPayloadBudget::default()),
                    ..Default::default()
                },
                Some(fixture.recovery.as_ref()),
            )
            .await
            .unwrap();
        crate::capture_fixtures::assert_operational_capture(&capture, &source, &records);
        assert_eq!(capture.source(), &source);
        assert_eq!(capture.records().len(), records.len());
        assert!(capture.is_read_complete(), "canonical EOF and native source partiality stay independent: {case:?}");
        assert!(!serde_json::to_string(&capture).unwrap().contains("transaction-private-canary"));
        if let Some(row) = capture.records().first() {
            let TelemetryRecord::Operational(culprit_core::Observation {
                body:
                    culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
                        culprit_core::facts::PostgresFact::PostgresTransactionMetadata(point),
                    )),
                ..
            }) = &row.row().record
            else {
                panic!()
            };
            assert!(culprit_core::telemetry::transaction_metadata_fits_source(point, capture.source()));
            assert_eq!(point.slrus[0].blocks_hit, Some(Counter::new(9_223_372_036_854_775_807)));
            assert_eq!(point.retention.holders[0].horizons[0].native_value, "1234");
        }
    }
}
pub async fn edited_cache_status_database_scope_or_native_xmin_cannot_borrow_the_original_point_receipt<
    H: StoreEvidenceHarness,
>() {
    let (source, records) = crate::capture_fixtures::transaction_metadata::transaction_metadata_evidence(
        crate::capture_fixtures::transaction_metadata::TransactionMetadataCase::Overflow,
    );
    let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
    let schema = fixture.catalog.get(TelemetryStream::OperationalSamples).unwrap();
    let details_column = schema.columns().iter().position(|column| column.name == "Details").unwrap();
    for (path, value) in [
        ("/caches/1/overflowed", json!(false)),
        ("/slrus/0/blocks_read", json!("43")),
        ("/slrus/0/stats_reset", json!("2020-01-01T10:00:00.000001Z")),
        ("/database_oid", json!("7")),
        ("/retention/holders/0/horizons/0/native_value", json!("1235")),
    ] {
        let mut rows = fixture.rows.clone();
        let mut details: Value = serde_json::from_str(rows[0][details_column].as_str().unwrap()).unwrap();
        *details.pointer_mut(path).unwrap() = value;
        rows[0][details_column] = json!(details.to_string());
        fixture.replies(vec![rows]);
        let error = fixture
            .reader()
            .read_capture(
                &fixture.range,
                &[EvidenceFamily::OperationalSamples],
                EvidenceReadBudget { page_rows: 1, ..Default::default() },
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
    }
}

pub async fn retained_slru_pair_corpus_preserves_native_bigints_resets_independent_bounds_and_shared_fields<
    H: StoreEvidenceHarness,
>() {
    let original = crate::capture_fixtures::transaction_metadata::transaction_metadata_original(
        TransactionMetadataWait::Subtransaction,
    );
    for case in crate::capture_fixtures::transaction_metadata::TransactionMetadataSlruCase::ALL {
        for (source, records) in crate::capture_fixtures::transaction_metadata::transaction_metadata_slru_pair(
            &original.focus,
            &original.execution,
            *case,
        ) {
            let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
            *fixture.recovery.fault.lock().unwrap() = Fault::None;
            fixture.reply_families(&[EvidenceFamily::OperationalSamples], 1);
            let capture = fixture
                .reader()
                .read_capture(
                    &fixture.range,
                    &[EvidenceFamily::OperationalSamples],
                    EvidenceReadBudget {
                        page_rows: 1,
                        recovery_payloads: Some(RecoveryPayloadBudget::default()),
                        ..Default::default()
                    },
                    Some(fixture.recovery.as_ref()),
                )
                .await
                .unwrap();
            crate::capture_fixtures::assert_operational_capture(&capture, &source, &records);
            assert!(capture.is_read_complete());
            let TelemetryRecord::Operational(culprit_core::Observation {
                body:
                    culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
                        culprit_core::facts::PostgresFact::PostgresTransactionMetadata(point),
                    )),
                ..
            }) = &capture.records()[0].row().record
            else {
                panic!()
            };
            assert_eq!(point.slrus.len(), 3);
            assert!(culprit_core::telemetry::transaction_metadata_fits_source(point, capture.source()));
        }
    }
}

pub async fn bounded_continuation_history_uses_the_same_canonical_native_body_decoder_and_keeps_both_answers<
    H: StoreEvidenceHarness,
>() {
    for case in crate::capture_fixtures::transaction_metadata::continuation::TransactionMetadataContinuationCase::ALL {
        let (source, records) =
            crate::capture_fixtures::transaction_metadata::continuation::transaction_metadata_continuation_history(
                *case,
            );
        let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
        *fixture.recovery.fault.lock().unwrap() = Fault::None;
        fixture.reply_families(&[EvidenceFamily::OperationalSamples], 1);
        let capture = fixture
            .reader()
            .read_capture(
                &fixture.range,
                &[EvidenceFamily::OperationalSamples],
                EvidenceReadBudget {
                    page_rows: 1,
                    recovery_payloads: Some(RecoveryPayloadBudget::default()),
                    ..Default::default()
                },
                Some(fixture.recovery.as_ref()),
            )
            .await
            .unwrap();
        crate::capture_fixtures::diagnostics::assert_diagnostic_capture(&capture, &source, &records);
        assert!(capture.is_read_complete(), "{case:?}");
        let TelemetryRecord::Operational(culprit_core::Observation {
            body: culprit_core::ObservationBody::DiagnosticRevision(revision),
            ..
        }) = &capture.records()[0].row().record
        else {
            panic!()
        };
        assert_eq!(revision.episode.source_reads.len(), MAX_TRANSACTION_METADATA_OBSERVATIONS);
        let first = revision
            .episode
            .source_reads
            .get(SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata))
            .unwrap();
        let second = revision
            .episode
            .source_reads
            .latest(SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata))
            .unwrap();
        assert_ne!(first.key(&revision.episode.id).unwrap(), second.key(&revision.episode.id).unwrap());
        assert!(matches!(first.state, SourceReadStageState::Answered { .. }));
        assert!(matches!(second.state, SourceReadStageState::Answered { .. }));
        assert!(!serde_json::to_string(&capture).unwrap().contains("transaction-private-canary"));
    }
}
