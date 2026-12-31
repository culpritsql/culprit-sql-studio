//! Compare two original table-memory observations across the nonce-owned table's recreation.

use culprit_mssql::catalog::reads::table_memory::TableMemory;
use culprit_mssql::operations::table_memory::{self, MssqlTableMemory, TableMemoryCoverage};

use super::{Captured, OwnedCaptures, smaller_login::tells_a_smaller_login};
use crate::mssql::telemetry::*;
use culprit_model::error::{Error, Result};
use culprit_model::error_detail::CollectionStop;
use culprit_mssql::row::invalid_data;
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_mssql_provider::native_test_support::{
    OwnedSourceFixture, finish_case, receipt_directory, save_cost_receipt,
};
use culprit_protocol::{CollectionStatus, SourceShutdown};
use futures_util::FutureExt;
use std::{panic::AssertUnwindSafe, time::Duration};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

#[tokio::test]
#[ignore = "requires a fresh nonce-owned disposable boxed SQL2022+ fixture with XTP; creates one two-row SCHEMA_ONLY table and owned memory filegroup; no cost qualification"]
async fn owned_selected_table_memory_is_real_factory_data_and_old_object_identity_cannot_attach_after_recreation() {
    let fixture = OwnedSourceFixture::open("culprit").await.unwrap();
    assert!(std::env::var_os("CULPRIT_MSSQL_REPLICATION_EXPECT_ROLE").is_none());
    assert!(std::env::var_os("CULPRIT_MSSQL_REPLICATION_EXPECT_GROUP").is_none());
    let cancellation = CancellationToken::new();
    let mut command = fixture.table_memory_control().unwrap();
    let mut captures = OwnedCaptures::new(fixture.provider()).unwrap();
    let transfer = AssertUnwindSafe(async {
        let target = command.create(&cancellation).await?;
        let original = capture(&mut captures, &cancellation, &target).await?;
        tells_a_smaller_login("mssql.table-memory", &mut captures, &original).await?;
        let replacement = command.recreate(&cancellation).await?;
        if replacement == target {
            return Err(invalid_data());
        }
        let refused =
            captures.capture(crate::mssql::selections::about::<TableMemory>(target.clone()), &cancellation).await;
        if !matches!(refused, Err(ref error) if matches!(
            CollectionStop::from_error(error), CollectionStop::SourceChanged | CollectionStop::SourceUnavailable
        )) {
            return Err(invalid_data());
        }
        if fixture.source_shutdown() != SourceShutdown::Quiescent {
            return Err(CollectionStop::CancellationUnconfirmed.error());
        }
        let later = capture(&mut captures, &cancellation, &replacement).await?;
        command.remove(&cancellation).await?;
        captures.verify_retained(&original).await?;
        captures.verify_retained(&later).await?;
        Ok::<_, Error>((original, later))
    })
    .catch_unwind();
    let (expired, result) = finish_case(Instant::now() + Duration::from_secs(60), &cancellation, transfer).await;
    // Same command client is always retired before assertions, including cancellation and intermediate source failure.
    let (shutdown, command_queries, metrics) = command.close().await;
    let metrics = metrics.map(culprit_core::telemetry::ReadWorkMetrics::from);
    let (original, later) = match result {
        Ok(result) => result.expect("real selected XTP observations and immutable original after object recreation"),
        Err(panic) => std::panic::resume_unwind(panic),
    };
    assert!(!expired);
    assert_eq!(shutdown, SourceShutdown::Quiescent);
    assert_eq!(command_queries, 3);
    let metrics = metrics.unwrap();
    assert!(!metrics.has_unconfirmed_work());
    for captured in [&original, &later] {
        let point = point(captured);
        assert!(point.allocated_table_kibibytes.is_some());
        assert!(point.used_table_kibibytes.is_some());
        assert!(point.allocated_indexes_kibibytes.is_some());
        assert!(point.used_indexes_kibibytes.is_some());
        assert!(point.allocated_table_kibibytes.is_some_and(|value| value.get() > 0));
        assert_eq!(captured.manifest.source_queries, 11);
        assert_eq!(captured.manifest.status, CollectionStatus::Complete);
        assert_eq!(captured.manifest.request.budget.max_queries, 12);
        assert_eq!(
            crate::mssql::recipes::declarations()
                .into_iter()
                .find(|recipe| recipe.id == "mssql.table-memory")
                .unwrap()
                .admission,
            RecipeAdmission::Unqualified
        );
    }
    assert_ne!(point(&original).table, point(&later).table);
    if std::env::var_os("CULPRIT_NATIVE_COST_RECEIPT_DIR").is_some() {
        save_cost_receipt(
            &receipt_directory(),
            "selected-table-memory-originals",
            &serde_json::json!({
                "successful":true,
                "original_manifest":original.manifest,
                "original_records":original.records,
                "replacement_manifest":later.manifest,
                "replacement_records":later.records,
                "old_target_refused_after_recreation":true,
                "originals_reverified_after_table_drop":true,
                "command_queries":command_queries,
                "command_metrics":metrics,
                "command_shutdown":"Quiescent",
                "source_setup_is_separately_reserved":true,
                "rejected_capture_native_query_count":null,
                "whole_case_cost_qualified":false,
                "native_cost_approved":false,
            }),
        )
        .unwrap();
    }
    // SQL2022 cannot remove the last XTP container. The same disposable supervisor destroys this owned artifact.
}
async fn capture(
    captures: &mut OwnedCaptures,
    cancellation: &CancellationToken,
    target: &MssqlObjectIdentity,
) -> Result<Captured> {
    captures.capture(crate::mssql::selections::about::<TableMemory>(target.clone()), cancellation).await
}
fn point(capture: &Captured) -> &MssqlTableMemory {
    let source = capture.source().unwrap();
    let SourceObservation::Snapshot {
        scope:
            Some(culprit_core::facts::EngineFact::Mssql(crate::mssql::MssqlFact::TableMemoryScope {
                metadata, target, ..
            })),
        ..
    } = &source.observation
    else {
        panic!("original table memory header")
    };
    assert!(metadata.available());
    assert!(table_memory::recorded_context(source).is_ok());
    let [record] = capture.records.as_slice() else { panic!("one native selected table memory row") };
    let TelemetryRecord::Operational(observation) = &record.record else { panic!("native operational sample") };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
        crate::mssql::MssqlFact::MssqlTableMemory(point),
    )) = &observation.body
    else {
        panic!("native table memory gauges")
    };
    assert_eq!(&point.table, target.as_ref());
    assert!(table_memory::point_fits_source(point, source));
    point
}
