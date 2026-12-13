use super::*;
use culprit_model::error_detail::DeliveryProblem;
use culprit_mssql::operations::change_feed::MssqlChangeFeedObservation;
use culprit_protocol::TelemetryStream;

pub async fn actual_replica_members_epochs_roles_and_unknown_partial_points_round_trip_without_changing_the_database<
    H: StoreEvidenceHarness,
>() {
    let cases = crate::capture_fixtures::source_partitions::replica_activity_evidence_cases();
    let (first, _) = &cases[0];
    for (index, (source, records)) in cases.iter().enumerate() {
        assert_eq!(source.target.telemetry_id().unwrap(), first.target.telemetry_id().unwrap());
        if index == 1 {
            assert_ne!(source.logical_source_id().unwrap(), first.logical_source_id().unwrap());
        } else if index == 2 {
            assert_eq!(source.logical_source_id().unwrap(), first.logical_source_id().unwrap());
            assert_ne!(source.captured_range().unwrap().scope_id, first.captured_range().unwrap().scope_id);
        } else if index == 3 {
            assert_eq!(source.captured_range().unwrap().scope_id, first.captured_range().unwrap().scope_id);
        }
        let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
        fixture.replies(fixture.rows.iter().map(|row| vec![row.clone()]).collect());
        let capture = fixture
            .reader()
            .read_capture(
                &fixture.range,
                &[EvidenceFamily::ActivityObservations],
                EvidenceReadBudget { page_rows: 1, ..budget() },
                None,
            )
            .await
            .unwrap();
        crate::capture_fixtures::source_partitions::assert_replica_activity_capture(&capture, source, records);
        let schema = fixture.catalog.get(TelemetryStream::ActivityObservations).unwrap();
        let logical = schema.columns().iter().position(|column| column.name == "LogicalSourceId").unwrap();
        assert!(fixture.rows.iter().all(|row| row[logical] == json!(source.logical_source_id().unwrap())));
        let publication = serde_json::to_string(&fixture.publication).unwrap();
        assert!(!publication.contains("private-compute-"));
    }
}

pub async fn replicated_history_uses_the_same_native_rows_across_read_members_and_local_scope_tampering_fails_proof<
    H: StoreEvidenceHarness,
>() {
    let mut expected = None;
    for (source, records) in crate::capture_fixtures::source_partitions::replicated_history_evidence_cases() {
        let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
        let families = [
            EvidenceFamily::QueryDefinitions,
            EvidenceFamily::PlanDefinitions,
            EvidenceFamily::QueryRuntime,
            EvidenceFamily::QueryWaits,
        ];
        fixture.reply_families(&families, 1);
        let capture = fixture
            .reader()
            .read_capture(&fixture.range, &families, EvidenceReadBudget { page_rows: 1, ..budget() }, None)
            .await
            .unwrap();
        assert!(capture.is_read_complete(), "{:?}", capture.gaps());
        let ids = capture.records().iter().map(|record| record.row().record_id.clone()).collect::<Vec<_>>();
        if let Some((logical, scope, previous)) = &expected {
            assert_eq!(&source.logical_source_id().unwrap(), logical);
            assert_eq!(&source.captured_range().unwrap().scope_id, scope);
            assert_eq!(&ids, previous);
        }
        expected = Some((source.logical_source_id().unwrap(), source.captured_range().unwrap().scope_id, ids));
    }
    let cases = crate::capture_fixtures::source_partitions::replica_activity_evidence_cases();
    let (source, records) = &cases[0];
    let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
    let schema = fixture.catalog.get(TelemetryStream::ActivityObservations).unwrap();
    for (field, replacement) in [
        ("SourceId", cases[1].0.captured_range().unwrap().scope_id),
        ("LogicalSourceId", cases[1].0.logical_source_id().unwrap()),
    ] {
        let column = schema.columns().iter().position(|column| column.name == field).unwrap();
        let mut changed = fixture.rows[0].clone();
        changed[column] = json!(replacement);
        fixture.replies(vec![vec![changed]]);
        let error = fixture
            .reader()
            .read_capture(&fixture.range, &[EvidenceFamily::ActivityObservations], budget(), None)
            .await
            .unwrap_err();
        assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Integrity)), "{field}");
    }
}

pub async fn readable_member_activity_and_all_cache_families_replay_separate_native_populations<
    H: StoreEvidenceHarness,
>() {
    let cases = crate::capture_fixtures::source_partitions::replica_workload_evidence_cases();
    assert_eq!(cases.len(), 8);
    for (index, (source, records)) in cases.iter().enumerate() {
        let family = match records[0].stream() {
            TelemetryStream::ActivityObservations => EvidenceFamily::ActivityObservations,
            TelemetryStream::OperationalSamples => EvidenceFamily::OperationalSamples,
            TelemetryStream::ObjectDefinitions => EvidenceFamily::ObjectDefinitions,
            _ => panic!("local workload families only"),
        };
        assert_eq!(records.len(), if index < 4 { 1 } else { 2 });
        if index >= 4 {
            let other = &cases[index - 4].0;
            assert_eq!(source.target, other.target);
            assert_ne!(source.logical_source_id().unwrap(), other.logical_source_id().unwrap());
            assert_ne!(source.captured_range().unwrap().scope_id, other.captured_range().unwrap().scope_id);
        }
        let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
        fixture.reply_families(&[family], 1);
        let capture = fixture
            .reader()
            .read_capture(&fixture.range, &[family], EvidenceReadBudget { page_rows: 1, ..budget() }, None)
            .await
            .unwrap();
        crate::capture_fixtures::assert_operational_capture(&capture, source, records);
        assert!(capture.source().is_partition_qualified());
        assert!(matches!(*fixture.recovery.fault.lock().unwrap(), Fault::Stall));
    }
}

pub async fn cdc_native_snapshot_status_progress_errors_and_gaps_round_trip_without_recovery<
    H: StoreEvidenceHarness,
>() {
    for case in crate::capture_fixtures::cdc::CdcCase::ALL {
        let (source, records) = crate::capture_fixtures::cdc::cdc_evidence(case);
        let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
        fixture.reply_families(&[EvidenceFamily::OperationalSamples], 1);
        let capture = fixture
            .reader()
            .read_capture(
                &fixture.range,
                &[EvidenceFamily::OperationalSamples],
                EvidenceReadBudget { page_rows: 1, ..budget() },
                None,
            )
            .await
            .unwrap();
        crate::capture_fixtures::assert_operational_capture(&capture, &source, &records);
        assert!(capture.is_read_complete());
        assert!(capture.records().iter().all(|row| match &row.row().record {
            TelemetryRecord::Operational(row) => matches!(
                row.body,
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    culprit_core::facts::MssqlFact::MssqlCdc(_)
                ))
            ),
            _ => false,
        }));
    }
}

pub async fn change_feed_original_availability_progress_errors_and_partial_coverage_round_trip_without_recovery<
    H: StoreEvidenceHarness,
>() {
    for case in crate::capture_fixtures::change_feed::ChangeFeedCase::ALL {
        let (source, records) = crate::capture_fixtures::change_feed::change_feed_evidence(case);
        let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
        fixture.reply_families(&[EvidenceFamily::OperationalSamples], 1);
        let capture = fixture
            .reader()
            .read_capture(
                &fixture.range,
                &[EvidenceFamily::OperationalSamples],
                EvidenceReadBudget { page_rows: 1, ..budget() },
                None,
            )
            .await
            .unwrap();
        crate::capture_fixtures::assert_operational_capture(&capture, &source, &records);
        assert!(capture.is_read_complete());
        assert!(capture.records().iter().all(|row|matches!(&row.row().record,TelemetryRecord::Operational(row) if matches!(row.body,culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::MssqlChangeFeed(_)))))));
        assert_eq!(capture.metrics().recovery_objects, 0);
    }
}

pub async fn changed_change_feed_task_or_table_group_cannot_borrow_the_original_native_receipt<
    H: StoreEvidenceHarness,
>() {
    for (pointer, replacement) in [
        ("/data/value/source_task", json!(255)),
        ("/data/value/table_group_id", json!("20000000-0000-0000-0000-000000000002")),
    ] {
        let (source, records) = crate::capture_fixtures::change_feed::change_feed_evidence(
            crate::capture_fixtures::change_feed::ChangeFeedCase::ProgressAndError,
        );
        let fixture = Fixture::new::<H>(source, records).await;
        let schema = fixture.catalog.get(TelemetryStream::OperationalSamples).unwrap();
        let column = schema.columns().iter().position(|c| c.name == "Details").unwrap();
        let mut rows = fixture.rows.clone();
        let index = rows
            .iter()
            .position(|row| {
                let details: Value = serde_json::from_str(row[column].as_str().unwrap()).unwrap();
                details["data"]["kind"] == "error"
            })
            .unwrap();
        let mut details: Value = serde_json::from_str(rows[index][column].as_str().unwrap()).unwrap();
        *details.pointer_mut(pointer).unwrap() = replacement;
        let altered: MssqlChangeFeedObservation = serde_json::from_value(details.clone()).unwrap();
        assert!(altered.is_valid());
        rows[index][column] = json!(serde_json::to_string(&details).unwrap());
        fixture.replies(rows.into_iter().map(|row| vec![row]).collect());
        let result = fixture
            .reader()
            .read_capture(
                &fixture.range,
                &[EvidenceFamily::OperationalSamples],
                EvidenceReadBudget { page_rows: 1, ..budget() },
                Some(fixture.recovery.as_ref()),
            )
            .await;
        assert!(result.is_err(), "{pointer}");
    }
}
