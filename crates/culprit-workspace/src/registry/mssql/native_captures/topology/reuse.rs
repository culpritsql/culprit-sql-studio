//! An owned index rebuild withdraws the native mapping while the original quiet capture stays replayable.

use culprit_core::telemetry::NativeDataset;
use culprit_mssql_portable::capture::MssqlDataset;

use super::*;
use culprit_model::coverage::SourceOutcome;
use culprit_model::{coverage::SourceState, error::Result, error_detail::CollectionStop, time::ObservationBounds};
use culprit_mssql_provider::native_test_support::{
    REBUILD_FIXTURE_DISPATCH_CAP, REBUILD_READER_QUERIES, REBUILD_TOTAL_QUERIES, shutdown_state,
};
use culprit_protocol::SourceShutdown;
use futures_util::FutureExt;
use std::panic::AssertUnwindSafe;

fn quiet_report(
    original: &super::super::Captured,
) -> Result<culprit_mssql::request_work::page_waits::report::PageWaitReport> {
    require_readable_capture(original)?;
    let snapshot = original.source()?.observation.snapshot().ok_or_else(|| invalid("original source absent"))?;
    if snapshot.records != 0
        || !original.records.is_empty()
        || snapshot.sources.len() != 1
        || snapshot.sources[0].state != SourceState::Partial
        || snapshot.sources[0].complete_scope
        || original.manifest.source_queries != QUIET_QUERIES
    {
        return Err(invalid("the mapping control cannot manufacture a page waiter or healthy complete population"));
    }
    let source = &snapshot.sources[0];
    culprit_core::analysis::page_waits::explain(
        &[],
        Some(&SourceOutcome {
            source: culprit_model::SourceId::parse(&source.source).expect("a valid source identifier"),
            state: source.state,
            reason: None,
        }),
        None,
        culprit_model::engine_access::EngineAccess::admitted(
            culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL)?,
        ),
    )
}

async fn prove(fixture: &mut PageFixture<'_>) -> Result<()> {
    let mut reader = fixture.prepare_rebuild().await?;
    let directory = receipt_directory();
    let quiet_total_cap = crate::registry::mssql::recipes::declarations()
        .into_iter()
        .find(|recipe| recipe.id == "mssql.page-wait-targets")
        .ok_or_else(|| invalid("the canonical native page source recipe is unavailable"))?
        .budget
        .max_queries;
    let result = AssertUnwindSafe(async {
        let before = reader.original().await?;
        let target = before.target;
        let original_target = serde_json::to_value(&target).unwrap();
        let mut captures = OwnedCaptures::new(fixture.provider()?)?;
        let quiet = captures.capture(
            CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets))),
            &CancellationToken::new(),
        ).await?;
        let report = quiet_report(&quiet)?;
        let quiet_context = quiet.source()?.snapshot_read_context()?;
        if !quiet_context.has_qualified_local_owner()
            || quiet_context.target != before.context.target
            || quiet_context.partition != before.context.partition
            || quiet_context.database_writable != before.context.database_writable
            || ObservationBounds::new(&before.context.observed_until, &quiet_context.observed_from).is_none()
        {
            return Err(invalid("the original quiet capture has another native owner, role or observation order"));
        }
        save_cost_receipt(&directory, "page-before-owned-index-rebuild", &serde_json::json!({
            "original_target":target,"quiet_original_manifest":quiet.manifest,"quiet_original_records":quiet.records,
            "quiet_original_report":report,"mapping_is_not_a_wait":true,
        }))?;
        Box::pin(fixture.rebuild_index()).await?;
        let after = reader.replacement().await?;
        if ObservationBounds::new(&quiet_context.observed_until, &after.observed_at).is_none() {
            return Err(invalid("the recorded quiet source and later rebuilt mapping clocks overlap out of order"));
        }
        Box::pin(fixture.release_holder_gate()).await?;
        captures.verify_retained(&quiet).await?;
        assert_eq!(quiet_report(&quiet)?, report);
        assert_eq!(serde_json::to_value(&target).unwrap(), original_target);
        save_cost_receipt(&directory, "page-after-owned-index-rebuild", &serde_json::json!({
            "original_target":target,"original_partition":after.original_partition,"original_hobt":after.original_hobt,
            "current_partition":after.current_partition,"current_hobt":after.current_hobt,
            "original_mapping_refused_at_both_new_points":true,"original_quiet_capture_and_report_unchanged":true,
            "native_page_wait_proved":false,"native_holder_proved":false,"page_aba_excluded":false,
        }))?;
        Ok::<_,culprit_model::error::Error>(())
    }).catch_unwind().await;
    let settled = Box::pin(reader.close()).await;
    let queries = settled.queries;
    let shutdown = settled.shutdown;
    let saved = save_cost_receipt(
        &directory,
        "owned-index-rebuild-refusal-outcome",
        &serde_json::json!({
            "body_error":result.as_ref().ok().and_then(|outcome|outcome.as_ref().err()),"panicked":result.is_err(),
            "source_reader_queries":queries,"source_reader_total_allowance_including_setup":REBUILD_TOTAL_QUERIES,
            "reader_metrics":settled.metrics.map(culprit_core::telemetry::ReadWorkMetrics::from),"reader_shutdown":shutdown_state(shutdown),
        "quiet_canonical_capture_cap":1,"quiet_capture_total_dispatch_cap_including_setup":quiet_total_cap,
        "fixture_dispatch_cap_including_all_session_setup_and_database_cleanup":REBUILD_FIXTURE_DISPATCH_CAP,
        "combined_dispatch_cap":REBUILD_TOTAL_QUERIES + quiet_total_cap + REBUILD_FIXTURE_DISPATCH_CAP,
        "expected_successful_dispatches":REBUILD_TOTAL_QUERIES + QUIET_QUERIES + (REBUILD_TOTAL_QUERIES - REBUILD_READER_QUERIES) + REBUILD_FIXTURE_DISPATCH_CAP,
        "fixture_added_rows":129,"rebuild_commands_cap":1,"source_cost_qualified":false,
        }),
    );
    match result {
        Err(panic) => std::panic::resume_unwind(panic),
        Ok(outcome) => outcome?,
    }
    if shutdown != SourceShutdown::Quiescent {
        return Err(CollectionStop::CancellationUnconfirmed.error());
    }
    if queries != REBUILD_READER_QUERIES {
        return Err(invalid("native rebuild control did not retain its complete fixed reader ledger"));
    }
    saved?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires the existing nonce-owned SQL2019+ fixture; actual index rebuild/mapping refusal only, not a page wait or holder"]
async fn local_owned_index_rebuild_refuses_the_original_page_mapping_and_preserves_its_recorded_history() {
    run_page_case(|fixture| Box::pin(prove(fixture))).await;
}
