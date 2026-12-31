//! The existing empty OFF/NO POPULATION fixture proves native grammar/empty original capture, not a failed crawl.

use super::{Captured, OwnedCaptures, smaller_login::tells_a_smaller_login};
use crate::mssql::telemetry::*;
use culprit_model::error::Result;
use culprit_mssql::{
    catalog::reads::full_text_populations::FullTextPopulations, operations::full_text_populations, row::invalid_data,
};
use culprit_mssql_provider::native_test_support::{FullTextFixture as Fixture, run_full_text_catalog};
use culprit_protocol::CollectionStatus;
use futures_util::FutureExt;
use std::panic::AssertUnwindSafe;
use tokio_util::sync::CancellationToken;

#[tokio::test]
#[ignore = "requires the nonce-owned SQL Server fixture with native IsFullTextInstalled=1"]
async fn owned_full_text_enabled_and_disabled_rows_match_scan_and_stream_without_starting_a_population() {
    run_full_text_catalog(true, |fixture| verify(fixture)).await;
}

#[tokio::test]
#[ignore = "requires the exact nonce-owned FTS image, fresh receipt directory and supervisor"]
async fn owned_full_text_runtime_population_retains_original_after_stop_with_supervisor_owned_background() {
    runtime::run().boxed_local().await;
}

mod runtime;

pub(super) fn verify<'a>(fixture: &'a mut Fixture<'_>) -> futures_util::future::LocalBoxFuture<'a, Result<()>> {
    async move {
        let (mut captures, original) = *capture(fixture).await?;
        tells_a_smaller_login("mssql.full-text-populations", &mut captures, &original).boxed_local().await?;
        let SourceObservation::Snapshot {
            snapshot,
            header: None,
            scope:
                Some(culprit_core::facts::EngineFact::Mssql(crate::mssql::MssqlFact::FullTextPopulationsScope { .. })),
        } = &original.source()?.observation
        else {
            return Err(invalid_data());
        };
        assert_eq!(
            snapshot.records, 0,
            "the exact owned index was created empty with CHANGE_TRACKING=OFF, NO POPULATION"
        );
        assert_eq!(snapshot.sources[0].state, culprit_model::coverage::SourceState::Empty);
        assert!(original.records.is_empty());
        verify_live_tables_wire_round_trip(fixture).await?;
        // Native empty-roster/identity/settlement evidence is separate from active/aborted/managed/cost qualification.
        Ok(())
    }
    .boxed_local()
}

async fn verify_live_tables_wire_round_trip(fixture: &Fixture<'_>) -> Result<()> {
    let target = fixture.population_target();
    let plain_name = fixture.plain_table();
    let indexed_name = fixture.indexed_table();
    let mut captures = OwnedCaptures::new(fixture.population_provider())?;
    let captured = captures
        .capture(CollectionSelection::plain_snapshot(SnapshotDataset::Tables), &CancellationToken::new())
        .boxed_local()
        .await?;
    assert_eq!(captured.manifest.status, CollectionStatus::Complete);
    let mut saw_plain = false;
    let mut saw_indexed = false;
    for exported in &captured.records {
        let round_tripped: TelemetryRecord =
            serde_json::from_slice(&serde_json::to_vec(&exported.record).unwrap()).unwrap();
        assert_eq!(round_tripped, exported.record);
        let TelemetryRecord::Operational(observation) = &round_tripped else {
            return Err(invalid_data());
        };
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            crate::mssql::MssqlFact::MssqlTable(table),
        )) = &observation.body
        else {
            return Err(invalid_data());
        };
        if table.schema == "dbo" && table.name == plain_name {
            saw_plain = true;
            assert_eq!(table.full_text.availability, culprit_mssql::catalog::MssqlCatalogAvailability::Available);
            assert!(table.full_text.index.is_none());
        } else if table.schema == "dbo" && table.name == indexed_name {
            saw_indexed = true;
            assert_eq!(table.full_text.availability, culprit_mssql::catalog::MssqlCatalogAvailability::Available);
            let index = table.full_text.index.as_ref().expect("live full-text index decoded through binding");
            assert_eq!(index.enabled, Some(true));
            assert_eq!(index.unique_index_id, Some(target.unique_index_id));
            assert_eq!(index.catalog_id, Some(target.catalog_id));
        }
    }
    assert!(saw_plain && saw_indexed, "both owned tables captured and wire-round-tripped through MssqlBinding");
    captures.verify_retained(&captured).boxed().await?;
    Ok(())
}

// Both owned cases use the same real source factory, collector, sealed original, native accounting and
// source-free readback. The independent empty assertion stays in verify(); runtime presence is separate.
async fn capture(fixture: &mut Fixture<'_>) -> Result<Box<(OwnedCaptures, Captured)>> {
    let target = fixture.population_target();
    let mut captures = OwnedCaptures::new(fixture.population_provider())?;
    fixture.begin_population_capture();
    let original = captures
        .capture(crate::mssql::selections::about::<FullTextPopulations>(target.clone()), &CancellationToken::new())
        .boxed_local()
        .await?;
    fixture.population_capture_settled();
    captures.verify_retained(&original).boxed().await?;
    let source = original.source()?;
    let context = full_text_populations::recorded_context(source)?;
    let SourceObservation::Snapshot {
        header: None,
        scope:
            Some(culprit_core::facts::EngineFact::Mssql(crate::mssql::MssqlFact::FullTextPopulationsScope {
                target: actual,
                ..
            })),
        ..
    } = &source.observation
    else {
        return Err(invalid_data());
    };
    assert_eq!(actual.as_ref(), &target);
    assert!(context.has_qualified_local_owner());
    assert_eq!(context.database_writable, Some(true));
    assert_eq!(original.manifest.source_queries, 10);
    let metrics = original.manifest.read_metrics.as_ref().unwrap();
    assert_eq!(metrics.active_tasks, 0);
    assert_eq!(metrics.untracked_tasks, 0);
    assert!(!metrics.has_unconfirmed_work());
    assert!(
        metrics
            .templates
            .iter()
            .all(|task| task.failures == 0 && task.timeouts == 0 && task.unconfirmed_cancellations == 0)
    );
    Ok(Box::new((captures, original)))
}
