//! The native mapping control must not record a wait or a healthy complete population.

use super::{OwnedCaptures, require_readable_capture};
use culprit_core::telemetry::NativeDataset;
use culprit_core::telemetry::*;
use culprit_model::{
    coverage::SourceState,
    error::{Error, Result},
};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_provider::native_test_support::{
    PageFixture, QUIET_QUERIES, TopologyMapping, receipt_directory, run_page_case, save_cost_receipt,
};
use culprit_read::cancellation::CollectionCancellation;

mod reuse;

fn invalid(reason: &str) -> Error {
    Error::invalid(reason)
}

#[tokio::test]
#[ignore = "requires a nonce-owned SQL2019+ fixture for exact heap, leaf and branch mapping"]
async fn local_owned_heap_and_leaf_mapping_require_exact_native_roster_without_wait_enrichment() {
    run_page_case(|fixture| Box::pin(prove(fixture))).await;
}

async fn prove(fixture: &mut PageFixture<'_>) -> Result<()> {
    let TopologyMapping { targets, queries, metrics } = fixture.map_owned_topology().await?;
    let mut outbox = OwnedCaptures::new(fixture.provider()?)?;
    let quiet = outbox
        .capture(
            CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
                MssqlDataset::PageWaitTargets,
            ))),
            &CollectionCancellation::default(),
        )
        .await?;
    require_readable_capture(&quiet)?;
    let original = quiet.source()?.observation.snapshot().ok_or_else(|| invalid("original page snapshot missing"))?;
    if !quiet.records.is_empty() || original.records != 0 {
        return Err(invalid(&format!(
            "quiet native source published {} rows with {} declared observations; a granted page lock is not an observed latch wait",
            quiet.records.len(),
            original.records
        )));
    }
    if quiet.manifest.source_queries != QUIET_QUERIES {
        return Err(invalid(&format!(
            "quiet native source used {} queries; expected {QUIET_QUERIES} without header enrichment",
            quiet.manifest.source_queries
        )));
    }
    if original
        .sources
        .iter()
        .any(|source| source.records != 0 || source.state != SourceState::Partial || source.complete_scope)
    {
        return Err(invalid(&format!("quiet native source coverage changed: {:?}", original.sources)));
    }
    Box::pin(fixture.release_holder_gate()).await?;
    outbox.verify_retained(&quiet).await?;
    save_cost_receipt(
        &receipt_directory(),
        "owned-page-topology-mapping-controls",
        &serde_json::json!({
            "successful":true,"native_targets":targets,"header_owner_queries":queries,"header_read_metrics":metrics.map(culprit_core::telemetry::ReadWorkMetrics::from),
            "quiet_original_manifest":quiet.manifest,"quiet_source_queries":QUIET_QUERIES,
            "extra_fixture_setup_dispatches":1,"extra_fixture_rows":129,
            "fixture_gate_lock_dispatches":1,"fixture_gate_rollback_dispatches":1,
            "fixture_gate_connections":1,"fixture_gate_is_not_a_latch_holder":true,
            "gate_work":"one owned transaction; two exact clustered endpoint keys and one heap row",
            "native_mapping_only":true,"quiet_source_population_complete":false,"healthy_zero_inferred":false,"actual_page_wait_proved":false,"latch_holder_proved":false,
            "branch_target_proved":true,"branch_locator_queries":1,"branch_locator_is_not_a_wait_or_holder":true,
            "physical_io_proved":false,"causal_contribution_proved":false,
            "continuous_allocation_proved":false,"source_cost_qualified":false,
        }),
    )?;
    Ok(())
}

#[test]
fn the_installed_mapping_case_keeps_the_canonical_writer_off_the_inline_stack() {
    fn frame_size<A, F: std::future::Future>(_: impl FnOnce(A) -> F) -> usize {
        std::mem::size_of::<F>()
    }
    let bytes = frame_size(|fixture: &'static mut PageFixture<'static>| prove(fixture));
    assert!(bytes <= 4096, "installed mapping fixture uses {bytes} bytes on its poll stack");
}
