use super::*;
use culprit_core::evidence::EvidenceCapture;
use culprit_core::evidence::NativeRange;
use culprit_model::{
    error_detail::DeliveryProblem,
    identity::FocusedRequestMembership,
    plan::{DefinitionPayload, digest},
};
use culprit_protocol::TelemetryStream;
use std::sync::atomic::Ordering;

const FAMILY: &[EvidenceFamily] = &[EvidenceFamily::OperationalSamples];

pub async fn exact_native_current_work_and_immutable_focus_round_trip_without_opening_payloads<
    H: StoreEvidenceHarness,
>() {
    let cases = crate::capture_fixtures::current_request_work::current_request_work_evidence_cases();
    assert_eq!(cases.len(), 13);
    for (source, records) in cases {
        let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
        let opens = fixture.recovery.object_reads.load(Ordering::SeqCst);
        let public = serde_json::to_string(&fixture.publication).unwrap();
        for private in ["private-current-work-client", "private-current-work-login", "private_current_column_"] {
            assert!(!public.contains(private));
        }
        fixture.replies(vec![fixture.rows.clone()]);
        let capture = read(&fixture, false).await.unwrap();
        assert_eq!(capture.source(), &source);
        assert_eq!(fixture.recovery.object_reads.load(Ordering::SeqCst), opens);
        let long = records.iter().any(|row| {
            row.definition_payloads()
                .any(|definition| matches!(definition.payload,DefinitionPayload::Available{text,..}if text.len()>1024))
        });
        if long {
            assert!(!capture.is_read_complete());
            assert!(capture.records().is_empty());
            assert!(matches!(
                capture.gaps()[0].reason,
                EvidenceGapReason::DetailInRecovery | EvidenceGapReason::NativeRepresentationRequired
            ));
        } else {
            crate::capture_fixtures::current_request_work::assert_current_request_work_capture(
                &capture, &source, &records,
            );
        }
        assert!(matches!(*fixture.recovery.fault.lock().unwrap(), Fault::Stall));
    }
}

pub async fn full_selected_sql_hydrates_once_but_a_missing_warehouse_point_is_not_resurrected<
    H: StoreEvidenceHarness,
>() {
    let (source, records) =
        crate::capture_fixtures::current_request_work::current_request_work_evidence_cases().pop().unwrap();
    let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
    let opens = fixture.recovery.object_reads.load(Ordering::SeqCst);
    *fixture.recovery.fault.lock().unwrap() = Fault::None;
    fixture.replies(vec![fixture.rows.clone()]);
    let capture = read(&fixture, true).await.unwrap();
    crate::capture_fixtures::current_request_work::assert_current_request_work_capture(&capture, &source, &records);
    assert_eq!(capture.metrics().recovery_objects, 1);
    assert_eq!(fixture.recovery.object_reads.load(Ordering::SeqCst) - opens, 1);
    assert_eq!(capture.capture_manifest_sha256(), fixture.range.manifest().capture_manifest_sha256);
    fixture.replies(vec![vec![]]);
    let absent = read(&fixture, true).await.unwrap();
    assert!(!absent.is_read_complete());
    assert!(absent.records().is_empty());
    assert_eq!(absent.gaps()[0].reason, EvidenceGapReason::MissingRows);
    assert_eq!(absent.source(), &source);
    assert_eq!(fixture.recovery.object_reads.load(Ordering::SeqCst) - opens, 1);
}

pub async fn actor_event_stage_parent_scope_and_exact_counter_tampering_fail_before_payload_recovery<
    H: StoreEvidenceHarness,
>() {
    let (source, records) =
        crate::capture_fixtures::current_request_work::current_request_work_evidence_cases().remove(0);
    let fixture = Fixture::new::<H>(source, records).await;
    let opens = fixture.recovery.object_reads.load(Ordering::SeqCst);
    *fixture.recovery.fault.lock().unwrap() = Fault::None;
    let schema = fixture.catalog.get(TelemetryStream::OperationalSamples).unwrap();
    let details = schema.columns().iter().position(|column| column.name == "Details").unwrap();
    for (pointer, value) in [
        ("/actor/session/generation", json!("108")),
        ("/actor/request/id", json!("99")),
        ("/work/thread_id", json!("108")),
        ("/work/statement_event_id", json!("99")),
        ("/work/stage/event/nesting_event_id", json!("99")),
        ("/work/stage/event/nesting_event_type", json!("STAGE")),
        ("/work/rows_examined", json!("9007199254740992")),
        ("/work/created_tmp_disk_tables", Value::Null),
        ("/database", json!("another_database")),
        ("/observed_at", json!("2020-01-01T11:59:00Z")),
    ] {
        let mut rows = fixture.rows.clone();
        let mut body: Value = serde_json::from_str(rows[0][details].as_str().unwrap()).unwrap();
        *body.pointer_mut(pointer).expect("declared native point field") = value;
        rows[0][details] = json!(serde_json::to_string(&body).unwrap());
        fixture.replies(vec![rows]);
        let error = read(&fixture, true).await.unwrap_err();
        assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Integrity)), "{pointer}");
        assert_eq!(fixture.recovery.object_reads.load(Ordering::SeqCst), opens);
    }
    for field in ["SourceId", "LogicalSourceId"] {
        let column = schema.columns().iter().position(|column| column.name == field).unwrap();
        let mut rows = fixture.rows.clone();
        rows[0][column] = json!(digest(b"wrong-current-work-source-or-native-epoch"));
        fixture.replies(vec![rows]);
        assert_eq!(
            read(&fixture, true).await.unwrap_err().detail,
            Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Integrity))
        );
    }
    let inventory = schema.columns().iter().position(|column| column.name == "DefinitionPayloads").unwrap();
    let mut rows = fixture.rows.clone();
    let mut payloads: Value = serde_json::from_str(rows[0][inventory].as_str().unwrap()).unwrap();
    assert_eq!(payloads[0]["pointer"], "/record/data/body/data/fact/data/statement");
    payloads[0]["sha256"] = json!(digest(b"different-selected-statement"));
    rows[0][inventory] = json!(serde_json::to_string(&payloads).unwrap());
    fixture.replies(vec![rows]);
    assert_eq!(
        read(&fixture, true).await.unwrap_err().detail,
        Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Integrity))
    );
    assert_eq!(fixture.recovery.object_reads.load(Ordering::SeqCst), opens);
}

pub async fn changed_public_focus_membership_role_or_count_cannot_replace_the_authenticated_native_header<
    H: StoreEvidenceHarness,
>() {
    for (pointer, value) in [
        ("/observation/data/focus_key", json!(digest(b"another-native-request-parent"))),
        ("/observation/data/membership", json!("unavailable")),
        ("/observation/data/database_writable", json!(false)),
        ("/observation/data/snapshot/records", json!(0)),
    ] {
        let (source, records) =
            crate::capture_fixtures::current_request_work::current_request_work_evidence_cases().remove(0);
        let mut fixture = Fixture::new::<H>(source, records).await;
        let column = fixture
            .catalog
            .publication()
            .columns()
            .iter()
            .position(|column| column.name == "SourceDescription")
            .unwrap();
        let mut public: Value = serde_json::from_str(fixture.publication[column].as_str().unwrap()).unwrap();
        *public.pointer_mut(pointer).unwrap() = value;
        fixture.publication[column] = json!(serde_json::to_string(&public).unwrap());
        let opens = fixture.recovery.object_reads.load(Ordering::SeqCst);
        fixture.replies(vec![fixture.rows.clone()]);
        assert_eq!(
            read(&fixture, false).await.unwrap_err().detail,
            Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Integrity)),
            "{pointer}"
        );
        assert_eq!(fixture.recovery.object_reads.load(Ordering::SeqCst), opens);
    }
}

pub async fn corrupt_truncated_or_late_failing_native_payloads_never_release_a_repaired_point<
    H: StoreEvidenceHarness,
>() {
    let (source, records) =
        crate::capture_fixtures::current_request_work::current_request_work_evidence_cases().pop().unwrap();
    let fixture = Fixture::new::<H>(source, records).await;
    for fault in [Fault::Corrupt, Fault::Truncate, Fault::LateError] {
        *fixture.recovery.fault.lock().unwrap() = fault;
        fixture.replies(vec![fixture.rows.clone()]);
        assert!(read(&fixture, true).await.is_err());
    }
}

async fn read(fixture: &Fixture, recovery: bool) -> culprit_model::Result<EvidenceCapture> {
    fixture
        .reader()
        .read_capture(
            &fixture.range,
            FAMILY,
            EvidenceReadBudget {
                recovery_payloads: recovery.then(RecoveryPayloadBudget::default),
                ..Default::default()
            },
            recovery.then_some(
                fixture.recovery.as_ref() as &dyn culprit_evidence::delivery::recovery::RecoveryRead<NativeRange>
            ),
        )
        .await
}

pub async fn postgres_copy_uses_the_same_operational_projection_recovery_and_gap_contract<H: StoreEvidenceHarness>() {
    for (source, records) in
        crate::capture_fixtures::current_request_work::postgres_copy::postgres_copy_evidence_cases()
    {
        let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
        let opens = fixture.recovery.object_reads.load(Ordering::SeqCst);
        fixture.replies(vec![fixture.rows.clone()]);
        let preview = read(&fixture, false).await.unwrap();
        assert_eq!(preview.source(), &source);
        assert_eq!(fixture.recovery.object_reads.load(Ordering::SeqCst), opens);
        let long = records.iter().any(|row| {
            row.definition_payloads()
                .any(|definition| matches!(definition.payload,DefinitionPayload::Available{text,..} if text.len()>1024))
        });
        if long {
            assert!(!preview.is_read_complete());
            assert!(preview.records().is_empty());
            assert!(preview.gaps().iter().any(|gap| matches!(
                gap.reason,
                EvidenceGapReason::DetailInRecovery | EvidenceGapReason::NativeRepresentationRequired
            )));
            *fixture.recovery.fault.lock().unwrap() = Fault::None;
            fixture.replies(vec![fixture.rows.clone()]);
            let hydrated = read(&fixture, true).await.unwrap();
            crate::capture_fixtures::current_request_work::assert_current_request_work_capture(
                &hydrated, &source, &records,
            );
            assert_eq!(hydrated.metrics().recovery_objects, 1);
            assert_eq!(fixture.recovery.object_reads.load(Ordering::SeqCst) - opens, 1);
        } else {
            crate::capture_fixtures::current_request_work::assert_current_request_work_capture(
                &preview, &source, &records,
            );
        }
        if !records.is_empty() {
            let before_missing = fixture.recovery.object_reads.load(Ordering::SeqCst);
            fixture.replies(vec![vec![]]);
            let missing = read(&fixture, true).await.unwrap();
            assert_eq!(missing.source(), &source);
            assert!(!missing.is_read_complete());
            assert!(missing.records().is_empty());
            assert_eq!(missing.gaps()[0].reason, EvidenceGapReason::MissingRows);
            let (_, snapshot, result) = missing.source().observation.current_request_work_result().unwrap();
            assert_eq!(snapshot.records, 1);
            assert_eq!(result.membership, FocusedRequestMembership::Observed);
            assert_eq!(fixture.recovery.object_reads.load(Ordering::SeqCst), before_missing);
        }
    }
}

pub async fn copy_native_kind_and_exact_counters_cannot_be_replaced_before_authenticated_recovery<
    H: StoreEvidenceHarness,
>() {
    let (source, records) =
        crate::capture_fixtures::current_request_work::postgres_copy::postgres_copy_evidence_cases().remove(0);
    let fixture = Fixture::new::<H>(source, records).await;
    let opens = fixture.recovery.object_reads.load(Ordering::SeqCst);
    *fixture.recovery.fault.lock().unwrap() = Fault::None;
    let schema = fixture.catalog.get(TelemetryStream::OperationalSamples).unwrap();
    let details = schema.columns().iter().position(|column| column.name == "Details").unwrap();
    let kind = schema.columns().iter().position(|column| column.name == "FactKind").unwrap();
    let mut rows = fixture.rows.clone();
    rows[0][kind] = json!("mysql:current-request-work");
    fixture.replies(vec![rows]);
    assert_eq!(
        read(&fixture, true).await.unwrap_err().detail,
        Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Integrity))
    );
    assert_eq!(fixture.recovery.object_reads.load(Ordering::SeqCst), opens);
    for (pointer, value) in [
        ("/progress/command", json!("from")),
        ("/progress/bytes_processed", json!("9007199254740992")),
        ("/progress/tuples_skipped", json!("0")),
        ("/actor/request/generation", json!("2020-01-01T11:00:01Z")),
    ] {
        let mut rows = fixture.rows.clone();
        let mut body: Value = serde_json::from_str(rows[0][details].as_str().unwrap()).unwrap();
        *body.pointer_mut(pointer).expect("native COPY field") = value;
        rows[0][details] = json!(serde_json::to_string(&body).unwrap());
        fixture.replies(vec![rows]);
        assert_eq!(
            read(&fixture, true).await.unwrap_err().detail,
            Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Integrity)),
            "{pointer}"
        );
        assert_eq!(fixture.recovery.object_reads.load(Ordering::SeqCst), opens);
    }
}

pub async fn public_copy_profile_is_explicit_authenticated_semantics_even_without_a_retained_native_body<
    H: StoreEvidenceHarness,
>() {
    for replacement in [None, Some("unknown-profile"), Some("mysql-statement-event")] {
        let (source, records) =
            crate::capture_fixtures::current_request_work::postgres_copy::postgres_copy_evidence_cases().remove(0);
        let mut fixture = Fixture::new::<H>(source, records).await;
        let column = fixture
            .catalog
            .publication()
            .columns()
            .iter()
            .position(|column| column.name == "SourceDescription")
            .unwrap();
        let mut public: Value = serde_json::from_str(fixture.publication[column].as_str().unwrap()).unwrap();
        assert_eq!(public.pointer("/observation/data/profile"), Some(&json!("postgres-copy")));
        match replacement {
            None => {
                public["observation"]["data"].as_object_mut().unwrap().remove("profile");
            }
            Some(value) => public["observation"]["data"]["profile"] = json!(value),
        }
        fixture.publication[column] = json!(serde_json::to_string(&public).unwrap());
        let opens = fixture.recovery.object_reads.load(Ordering::SeqCst);
        fixture.replies(vec![fixture.rows.clone()]);
        assert_eq!(
            read(&fixture, false).await.unwrap_err().detail,
            Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Integrity)),
            "{replacement:?}"
        );
        assert_eq!(fixture.recovery.object_reads.load(Ordering::SeqCst), opens);
    }
}

pub async fn mssql_current_request_and_cache_generation_share_the_canonical_reader_without_public_repair<
    H: StoreEvidenceHarness,
>() {
    for (source, records) in crate::capture_fixtures::current_request_work::mssql::mssql_current_work_evidence_cases() {
        let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
        let opens = fixture.recovery.object_reads.load(Ordering::SeqCst);
        fixture.replies(vec![fixture.rows.clone()]);
        let capture = read(&fixture, false).await.unwrap();
        crate::capture_fixtures::current_request_work::assert_current_request_work_capture(&capture, &source, &records);
        assert_eq!(fixture.recovery.object_reads.load(Ordering::SeqCst), opens);
        assert!(!serde_json::to_string(&fixture.publication).unwrap().contains("private-current-request-secret"));
    }
    let (source, records) = crate::capture_fixtures::current_request_work::mssql::mssql_current_work_evidence(
        crate::capture_fixtures::current_request_work::mssql::MssqlWorkCase::Observed,
    );
    let fixture = Fixture::new::<H>(source, records).await;
    let opens = fixture.recovery.object_reads.load(Ordering::SeqCst);
    let schema = fixture.catalog.get(TelemetryStream::OperationalSamples).unwrap();
    let details = schema.columns().iter().position(|c| c.name == "Details").unwrap();
    for (pointer, value) in crate::capture_fixtures::current_request_work::mssql::mssql_current_work_tamper_cases() {
        let mut rows = fixture.rows.clone();
        let mut body: Value = serde_json::from_str(rows[0][details].as_str().unwrap()).unwrap();
        *body.pointer_mut(pointer).unwrap() = value;
        rows[0][details] = json!(serde_json::to_string(&body).unwrap());
        fixture.replies(vec![rows]);
        assert_eq!(
            read(&fixture, true).await.unwrap_err().detail,
            Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Integrity)),
            "{pointer}"
        );
        assert_eq!(fixture.recovery.object_reads.load(Ordering::SeqCst), opens);
    }
}

pub async fn current_execution_profile_uses_same_canonical_eof_reader_and_preserves_unknowns_without_public_authority<
    H: StoreEvidenceHarness,
>() {
    for (source, records) in
        crate::capture_fixtures::current_execution_profile::current_execution_profile_evidence_cases()
    {
        let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
        let opens = fixture.recovery.object_reads.load(Ordering::SeqCst);
        fixture.replies(vec![fixture.rows.clone()]);
        let public = read(&fixture, false).await.unwrap();
        assert!(!public.is_read_complete() && public.records().is_empty());
        assert!(public.gaps().iter().any(|gap| matches!(
            gap.reason,
            EvidenceGapReason::NativeRepresentationRequired | EvidenceGapReason::DetailInRecovery
        )));
        assert_eq!(fixture.recovery.object_reads.load(Ordering::SeqCst), opens);
        *fixture.recovery.fault.lock().unwrap() = Fault::None;
        fixture.replies(vec![fixture.rows.clone()]);
        let original = read(&fixture, true).await.unwrap();
        crate::capture_fixtures::current_execution_profile::assert_current_execution_profile_capture(
            &original, &source, &records,
        );
        assert_eq!(original.metrics().recovery_objects, 1);
        fixture.replies(vec![vec![]]);
        let missing = read(&fixture, true).await.unwrap();
        assert!(!missing.is_read_complete() && missing.records().is_empty());
        assert_eq!(missing.gaps()[0].reason, EvidenceGapReason::MissingRows);
    }
}
pub async fn public_profile_counter_plan_or_focus_tamper_refuses_before_recovery_and_never_repairs_originals<
    H: StoreEvidenceHarness,
>() {
    let (source, records) =
        crate::capture_fixtures::current_execution_profile::current_execution_profile_evidence_cases().remove(0);
    let fixture = Fixture::new::<H>(source, records).await;
    let opens = fixture.recovery.object_reads.load(Ordering::SeqCst);
    let schema = fixture.catalog.get(TelemetryStream::OperationalSamples).unwrap();
    let details = schema.columns().iter().position(|column| column.name == "Details").unwrap();
    *fixture.recovery.fault.lock().unwrap() = Fault::None;
    for (pointer, value) in [
        ("/profiles/rows/1/counters/rows_returned", json!("9007199254740992")),
        ("/profiles/operators/plan_sha256", json!(digest(b"foreign-plan"))),
        ("/context/key", json!(digest(b"foreign-native-scope"))),
        ("/focus/key", json!(digest(b"foreign-native-actor"))),
    ] {
        let mut rows = fixture.rows.clone();
        let mut body: Value = serde_json::from_str(rows[0][details].as_str().unwrap()).unwrap();
        *body.pointer_mut(pointer).unwrap() = value;
        rows[0][details] = json!(serde_json::to_string(&body).unwrap());
        fixture.replies(vec![rows]);
        assert_eq!(
            read(&fixture, true).await.unwrap_err().detail,
            Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Integrity)),
            "{pointer}"
        );
        assert_eq!(fixture.recovery.object_reads.load(Ordering::SeqCst), opens);
    }
}

pub async fn clickhouse_process_work_keeps_its_original_request_and_exact_counters<H: StoreEvidenceHarness>() {
    let (source, records) = crate::capture_fixtures::current_request_work::clickhouse_current_request_work_evidence();
    let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
    fixture.replies(vec![fixture.rows.clone()]);
    let capture = read(&fixture, false).await.unwrap();
    crate::capture_fixtures::current_request_work::assert_current_request_work_capture(&capture, &source, &records);
}
