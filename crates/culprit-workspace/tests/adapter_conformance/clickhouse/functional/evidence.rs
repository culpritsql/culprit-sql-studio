use super::*;
use culprit_evidence::analytical::evidence::*;
use culprit_evidence::analytical::indexes::ProjectionIndexes;
use culprit_model::{
    error_detail::DeliveryProblem,
    native_counters::CounterUnit,
    plan::{DefinitionPayload, PayloadUnavailable, digest},
    runtime_measurement::MeasurementValue,
};
use culprit_protocol::TelemetryStream;
use std::sync::atomic::Ordering;

#[path = "../evidence/suspect_pages/assertions.rs"]
mod suspect_pages;

fn mssql_fixture_grammar() -> &'static culprit_model::dialect::grammar::GrammarProfile {
    let id = culprit_portable_roster::engine_ids::MSSQL;
    culprit_portable_roster::builtin_subset(std::slice::from_ref(&id)).unwrap().require(&id).unwrap().grammar()
}

#[tokio::test]
#[ignore = "requires the owned ClickHouse container from dev/smoke-clickhouse.py"]
async fn typed_evidence_reads_keep_nanoseconds_unknowns_scope_and_native_counter_epochs() {
    let server = Server::new();
    server.deploy();
    let catalog = SchemaCatalog::new().unwrap();
    suspect_pages_readback(&server, &catalog).await;
    let budget = EvidenceReadBudget { page_bytes: 1024 * 1024, max_bytes: 1024 * 1024, ..Default::default() };
    let (source, mut record) = crate::common::collector::pool_history();
    let TelemetryRecord::ResourceSample(culprit_core::telemetry::ResourceSampleRecord::Portable(sample)) = &mut record
    else {
        panic!()
    };
    sample.at = "2020-01-01T06:00:15.000000001Z".into();
    let scenario = Scenario::new(
        &server,
        Recovery::capture(server.client.destination(), catalog.digest(), source, vec![record], 80_000),
    )
    .await;
    let reader = culprit_store_clickhouse::evidence::new(
        server.client.clone(),
        Arc::new(ProjectionIndexes::new(scenario.indexes.clone())),
    )
    .unwrap();
    let unpublished =
        reader.read_capture(&scenario.range, &[EvidenceFamily::ResourceSamples], budget, None).await.unwrap();
    assert!(!unpublished.is_read_complete());
    assert_eq!(unpublished.gaps()[0].reason, EvidenceGapReason::NotPublished);
    scenario.complete().await;
    *scenario.recovery.fault.lock().unwrap() = Fault::Stall;
    let result = reader.read_capture(&scenario.range, &[EvidenceFamily::ResourceSamples], budget, None).await.unwrap();
    assert!(result.is_read_complete());
    let TelemetryRecord::ResourceSample(culprit_core::telemetry::ResourceSampleRecord::Portable(sample)) =
        &result.records()[0].row().record
    else {
        panic!()
    };
    assert_eq!(sample.at, "2020-01-01T06:00:15.000000001Z");
    assert!(sample.replica_id.is_none());
    assert_eq!(sample.metrics[0].value, Some(0.0));
    assert!(sample.metrics[1].value.is_none());
    assert_eq!(sample.metrics[3].scope, culprit_model::MeasurementScope::Server);
    assert!(!sample.metrics[3].describes_subject(&result.source().target));

    let scenario = Scenario::new(
        &server,
        crate::common::shared_operational_capture(server.client.destination(), catalog.digest()),
    )
    .await;
    scenario.complete().await;
    *scenario.recovery.fault.lock().unwrap() = Fault::Stall;
    let reader = culprit_store_clickhouse::evidence::new(
        server.client.clone(),
        Arc::new(ProjectionIndexes::new(scenario.indexes.clone())),
    )
    .unwrap();
    let result = reader
        .read_capture(
            &scenario.range,
            &[EvidenceFamily::OperationalSamples],
            EvidenceReadBudget { page_rows: 1, ..budget },
            None,
        )
        .await
        .unwrap();
    assert!(result.is_read_complete());
    assert_eq!(result.records().len(), 4);
    assert_eq!(result.metrics().pages, 4);
    let mut kinds = std::collections::BTreeSet::new();
    for record in result.records() {
        let TelemetryRecord::Operational(observation) = &record.row().record else { panic!() };
        match &observation.body {
            culprit_core::ObservationBody::CounterSet(set) => {
                kinds.insert("counter-set");
                assert_eq!(set.scope, culprit_model::MeasurementScope::Server);
                assert_eq!(set.counters[0].value, MeasurementValue::Integer("0".into()));
                assert_eq!(set.counters[1].value, MeasurementValue::Integer("9007199254740993".into()));
                assert_eq!(
                    set.counters[1].reset,
                    culprit_model::time::ResetMarker::At("2020-01-01T01:00:00.000000001Z".into())
                );
                assert_eq!(set.properties["native_nulls"], "committed_kb");
                assert_eq!(set.properties["unavailable_columns"], "target_kb");
            }
            culprit_core::ObservationBody::CounterSample(counter) => {
                kinds.insert("counter");
                assert_eq!(counter.value, MeasurementValue::Integer("0".into()));
                assert_eq!(counter.unit, CounterUnit::Count);
                assert_eq!(counter.scope, culprit_model::MeasurementScope::Server);
            }
            culprit_core::ObservationBody::OperationalSpace(space) => {
                kinds.insert("space");
                assert_eq!(space.scope, culprit_model::resources::FileScope::Server);
                assert!(space.used_bytes.is_none());
                assert_eq!(space.total_bytes.as_deref(), Some("1024"));
                assert_eq!(space.parts[0].bytes.as_deref(), Some("0"));
                assert!(space.parts[1].bytes.is_none());
            }
            _ => panic!("unexpected fixture fact"),
        }
    }
    assert_eq!(kinds, std::collections::BTreeSet::from(["counter-set", "counter", "space"]));

    let (source, mut records) = culprit_workspace::capture_fixtures::queries::query_evidence();
    let TelemetryRecord::QueryRuntime(runtime) = &mut records[2] else { panic!() };
    runtime.first_execution_at = Some("2020-01-01T06:00:00.123456001Z".into());
    let scenario = Scenario::new(
        &server,
        Recovery::capture(server.client.destination(), catalog.digest(), source.clone(), records.clone(), 90_000),
    )
    .await;
    scenario.complete().await;
    *scenario.recovery.fault.lock().unwrap() = Fault::Stall;
    let reader = culprit_store_clickhouse::evidence::new(
        server.client.clone(),
        Arc::new(ProjectionIndexes::new(scenario.indexes.clone())),
    )
    .unwrap();
    let families = [
        EvidenceFamily::QueryDefinitions,
        EvidenceFamily::PlanDefinitions,
        EvidenceFamily::QueryRuntime,
        EvidenceFamily::QueryWaits,
    ];
    let result = reader
        .read_capture(&scenario.range, &families, EvidenceReadBudget { page_rows: 1, ..budget }, None)
        .await
        .unwrap();
    assert!(result.is_read_complete());
    assert_eq!(result.source(), &source);
    assert_eq!(result.records().len(), records.len());
    for record in records {
        let expected = ExportedRecord::new(&source, result.capture(), record).unwrap();
        assert_eq!(
            result.records().iter().find(|record| record.row().record_id == expected.record_id).unwrap().row(),
            &expected
        );
    }
    let table = culprit_store_clickhouse::schema::quote(catalog.get(TelemetryStream::PlanDefinitions).unwrap().table());
    server.execute(&format!(
        "INSERT INTO {table} SELECT * REPLACE('{}' AS QueryDefinitionId) FROM {table} WHERE RangeId='{}' LIMIT 1",
        digest(b"another-native-query-parent"),
        scenario.range.manifest().range_id,
    ));
    let error = reader.read_capture(&scenario.range, &families, budget, None).await.unwrap_err();
    assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity)));

    let sql = DefinitionPayload::sql_with_grammar(
        "SELECT payload FROM dbo.orders WHERE customer_id=9264",
        mssql_fixture_grammar(),
    );
    for (index, (family, (source, records))) in [
        culprit_workspace::capture_fixtures::observations::request_memory_evidence(sql, true),
        culprit_workspace::capture_fixtures::observations::request_memory_evidence(
            DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted },
            true,
        ),
        culprit_workspace::capture_fixtures::observations::request_memory_evidence(
            DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
            false,
        ),
        culprit_workspace::capture_fixtures::observations::retention_evidence(),
        culprit_workspace::capture_fixtures::observations::retention_coverage_only_evidence(vec![
            CleanupHorizon::Data,
            CleanupHorizon::Catalog,
        ]),
        culprit_workspace::capture_fixtures::observations::retention_coverage_only_evidence(vec![]),
        culprit_workspace::capture_fixtures::observations::memory_failure_evidence(),
        culprit_workspace::capture_fixtures::galera::galera_evidence(
            culprit_workspace::capture_fixtures::galera::GaleraCase::NonPrimary,
        ),
        culprit_workspace::capture_fixtures::galera::galera_evidence(
            culprit_workspace::capture_fixtures::galera::GaleraCase::Disconnected,
        ),
        culprit_workspace::capture_fixtures::diagnostic_originals::ysql_storage_wait_evidence(),
        culprit_workspace::capture_fixtures::jobs::jobs_evidence(
            culprit_workspace::capture_fixtures::jobs::JobsCase::MaterializationDeadline,
        ),
        culprit_workspace::capture_fixtures::group_replication::group_replication_evidence(
            culprit_workspace::capture_fixtures::group_replication::GroupReplicationCase::MemberError,
        ),
        culprit_workspace::capture_fixtures::group_replication::group_replication_evidence(
            culprit_workspace::capture_fixtures::group_replication::GroupReplicationCase::Unreachable,
        ),
    ]
    .into_iter()
    .chain(culprit_workspace::capture_fixtures::native_failures::native_failure_evidence_cases())
    .chain(culprit_workspace::capture_fixtures::request_memory::request_memory_evidence_cases())
    .chain(culprit_workspace::capture_fixtures::session_memory::session_memory_evidence_cases())
    .chain(culprit_workspace::capture_fixtures::page_waits::page_wait_evidence_cases())
    .chain(culprit_workspace::capture_fixtures::task_space::task_space_evidence_cases())
    .chain(culprit_workspace::capture_fixtures::mysql_digest::mysql_digest_windows())
    .chain(culprit_workspace::capture_fixtures::statement_work::statement_work_evidence_cases())
    .chain(crate::common::runtime_distributions::runtime_distribution_evidence_cases())
    .chain(std::iter::once(culprit_workspace::capture_fixtures::clickhouse::clickhouse_archive_capture()))
    .map(|case| (EvidenceFamily::OperationalSamples, case))
    .chain([(
        EvidenceFamily::ReplicationSamples,
        culprit_workspace::capture_fixtures::replication::replication_evidence(
            culprit_workspace::capture_fixtures::replication::ReplicationCase::MySqlPurgedGtids,
        ),
    )])
    .enumerate()
    {
        let scenario = Scenario::new(
            &server,
            Recovery::capture(
                server.client.destination(),
                catalog.digest(),
                source.clone(),
                records.clone(),
                110_000 + index as u64,
            ),
        )
        .await;
        scenario.complete().await;
        *scenario.recovery.fault.lock().unwrap() = Fault::Stall;
        let reader = culprit_store_clickhouse::evidence::new(
            server.client.clone(),
            Arc::new(ProjectionIndexes::new(scenario.indexes.clone())),
        )
        .unwrap();
        let result = reader.read_capture(&scenario.range, &[family], budget, None).await.unwrap();
        assert!(result.is_read_complete(), "{:?}", result.gaps());
        assert_eq!(result.source(), &source);
        assert_eq!(result.records().len(), records.len());
        for native in &records {
            let expected = ExportedRecord::new(&source, result.capture(), native.clone()).unwrap();
            assert!(result.records().iter().any(|record| record.row() == &expected));
        }
    }
    for (index, (source, records)) in
        culprit_workspace::capture_fixtures::activity::activity_evidence_cases().into_iter().enumerate()
    {
        let scenario = Scenario::new(
            &server,
            Recovery::capture(
                server.client.destination(),
                catalog.digest(),
                source.clone(),
                records.clone(),
                230_000 + index as u64,
            ),
        )
        .await;
        scenario.complete().await;
        *scenario.recovery.fault.lock().unwrap() = Fault::Stall;
        let reader = culprit_store_clickhouse::evidence::new(
            server.client.clone(),
            Arc::new(ProjectionIndexes::new(scenario.indexes.clone())),
        )
        .unwrap();
        let capture = reader
            .read_capture(
                &scenario.range,
                &[EvidenceFamily::ActivityObservations],
                EvidenceReadBudget { page_rows: 1, ..budget },
                None,
            )
            .await
            .unwrap();
        culprit_workspace::capture_fixtures::activity::assert_activity_capture(&capture, &source, &records);
    }
    let sql = format!("SELECT {}last_column FROM dbo.orders", "column_name,".repeat(200));
    let (source, records) = culprit_workspace::capture_fixtures::observations::request_memory_evidence(
        DefinitionPayload::sql_with_grammar(&sql, mssql_fixture_grammar()),
        true,
    );
    let scenario = Scenario::new(
        &server,
        Recovery::capture(server.client.destination(), catalog.digest(), source, records, 110_100),
    )
    .await;
    scenario.complete().await;
    *scenario.recovery.fault.lock().unwrap() = Fault::Stall;
    let reader = culprit_store_clickhouse::evidence::new(
        server.client.clone(),
        Arc::new(ProjectionIndexes::new(scenario.indexes.clone())),
    )
    .unwrap();
    let result =
        reader.read_capture(&scenario.range, &[EvidenceFamily::OperationalSamples], budget, None).await.unwrap();
    assert!(!result.is_read_complete());
    assert!(result.records().is_empty());
    assert_eq!(result.gaps()[0].reason, EvidenceGapReason::DetailInRecovery);
}

async fn suspect_pages_readback(server: &Server, catalog: &SchemaCatalog) {
    use suspect_pages::{ACTIVE_RETAINED_ROWS, Case, FAMILY, STREAM, assert_readback, budget, evidence};

    // Keep every case in the same landing tables so an unrelated range cannot fill a missing point.
    for (index, case) in Case::ALL.into_iter().enumerate() {
        let (source, records) = evidence(case);
        let scenario = Scenario::new(
            server,
            Recovery::capture(
                server.client.destination(),
                catalog.digest(),
                source.clone(),
                records.clone(),
                240_000 + index as u64,
            ),
        )
        .await;
        let reader = culprit_store_clickhouse::evidence::new(
            server.client.clone(),
            Arc::new(ProjectionIndexes::new(scenario.indexes.clone())),
        )
        .unwrap();

        scenario.dispatch().await;
        let unpublished = reader.read_capture(&scenario.range, FAMILY, budget(), None).await.unwrap();
        assert!(unpublished.records().is_empty());
        assert_eq!(unpublished.gaps()[0].reason, EvidenceGapReason::NotPublished);
        let publication = scenario.publish().await;
        assert_eq!(publication.range_id, scenario.range.manifest().range_id);
        assert_eq!(publication.manifest_digest, scenario.range.manifest_digest());

        *scenario.recovery.fault.lock().unwrap() = Fault::Stall;
        let opens = scenario.recovery.object_reads.load(Ordering::SeqCst);
        let capture = reader.read_capture(&scenario.range, FAMILY, budget(), None).await.unwrap();
        assert_readback(case, &capture, &source, &records, &scenario.range, catalog);

        if case == Case::Active {
            // The replacement is valid Details JSON in the same physical custody columns as the original.
            let table = culprit_store_clickhouse::schema::quote(catalog.get(STREAM).unwrap().table());
            server.execute(&format!(
                "INSERT INTO {table} SELECT * REPLACE(replaceOne(Details, '{ACTIVE_RETAINED_ROWS}', '9007199254740994') \
                 AS Details) FROM {table} WHERE RangeId='{}' LIMIT 1",
                publication.range_id,
            ));
            let error = reader.read_capture(&scenario.range, FAMILY, budget(), None).await.unwrap_err();
            assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
        }
        assert_eq!(scenario.recovery.object_reads.load(Ordering::SeqCst), opens);
    }
}
