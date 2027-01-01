//! Capture the exact native columnstore target before deletion, after deletion and after truncation.

use super::{Captured, OwnedCaptures, smaller_login::tells_a_smaller_login};
use crate::mssql::telemetry::*;
use crate::{TelemetryProvider, TelemetryRequest};
use culprit_model::coverage::SourceState;
use culprit_model::{error_detail::CollectionStop, time::SourceContinuity};
use culprit_mssql::{
    catalog::reads::columnstore_rowgroups::ColumnstoreRowgroups,
    columnstore_rowgroups::{self, MssqlColumnstoreRowgroup, MssqlColumnstoreTarget},
};
use culprit_mssql_provider::native_test_support::with_rowgroup_fixture;
use culprit_protocol::{CollectionBudget, CollectionStatus, CollectionSubject};
use tokio_util::sync::CancellationToken;

fn selection(target: &MssqlColumnstoreTarget) -> CollectionSelection {
    crate::mssql::selections::about::<ColumnstoreRowgroups>(target.clone())
}
fn points(capture: &Captured) -> Vec<&MssqlColumnstoreRowgroup> {
    capture
        .records
        .iter()
        .map(|record| {
            let TelemetryRecord::Operational(row) = &record.record else { panic!("original rowgroup record") };
            let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::mssql::MssqlFact::MssqlColumnstoreRowgroup(point),
            )) = &row.body
            else {
                panic!("original rowgroup native fact")
            };
            assert!(columnstore_rowgroups::point_fits_source(point, capture.source().unwrap()));
            point.as_ref()
        })
        .collect()
}
async fn capture(captures: &mut OwnedCaptures, target: &MssqlColumnstoreTarget) -> Captured {
    let captured = captures
        .capture(selection(target), &CancellationToken::new())
        .await
        .expect("actual registered selected rowgroup source");
    assert_eq!(captured.manifest.status, CollectionStatus::Complete);
    assert_eq!(captured.manifest.source_queries, 11);
    assert_eq!(captured.source().unwrap().continuity, SourceContinuity::Unverified);
    assert!(captured.source().unwrap().partition.is_qualified());
    captured
}

#[tokio::test]
#[ignore = "requires explicit nonce-owned SQL2022+ fixture; only existing two-row fixture DDL/DML, no production scan or cost qualification"]
async fn owned_selected_rowgroups_keep_compressed_deleted_empty_and_native_target_refusal_separate() {
    with_rowgroup_fixture(|fixture| {
        Box::pin(async move {
            let target = fixture.target("rowgroup-parent").await;
            let mut captures = OwnedCaptures::new(fixture.provider()).unwrap();
            let initial = capture(&mut captures, &target).await;
            assert!(
                points(&initial).iter().any(|point| point.state == 3
                    && point.total_rows == Some(culprit_model::Counter::new(2))
                    && point.deleted_rows == Some(culprit_model::Counter::new(0))),
                "the real index build must supply a compressed native two-row group"
            );
            assert!(points(&initial).iter().all(|point| point.delta_store_hobt_id.is_none()));
            tells_a_smaller_login("mssql.columnstore-rowgroups", &mut captures, &initial).await.unwrap();
            fixture.prove_native_denial(&target).await;
            fixture.delete_row().await;
            let deleted = capture(&mut captures, &target).await;
            assert!(
                points(&deleted).iter().any(|point| point.state == 3
                    && point.total_rows == Some(culprit_model::Counter::new(2))
                    && point.deleted_rows == Some(culprit_model::Counter::new(1))),
                "native deleted rows remain physically stored"
            );
            fixture.truncate().await;
            let empty_target = fixture.target("empty-rowgroup-parent").await;
            let empty = capture(&mut captures, &empty_target).await;
            assert!(empty.records.is_empty());
            assert_eq!(empty.source().unwrap().observation.snapshot().unwrap().sources[0].state, SourceState::Empty);
            let mut wrong = empty_target.clone();
            wrong.table_modified_without_offset = "1900-01-01T00:00:00.000".into();
            let request = CollectionRequest {
                subject: CollectionSubject::Database,
                selection: selection(&wrong),
                budget: CollectionBudget::default(),
            };
            let mut refused = captures.provider.telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
            let error = refused.describe().await.unwrap_err();
            fixture.require_quiescent(refused.close().await);
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
            for original in [&initial, &deleted, &empty] {
                captures.verify_retained(original).await.unwrap();
            }
        })
    })
    .await;
}
