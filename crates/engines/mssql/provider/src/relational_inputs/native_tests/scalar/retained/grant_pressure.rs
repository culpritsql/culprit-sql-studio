//! Native diagnostic controls pay their own source queries and never qualify the grant archive.
use crate::{
    activity::memory::native_tests::fixture::Fixture,
    conn::Pool,
    relational_inputs::native_tests::scalar::{
        ParameterValues, assert_context,
        grant_control::{settled_scalar_outcome, start_scalar_probe},
        probe::CacheExpectation,
    },
};
use futures_util::FutureExt;
use serde_json::json;
use std::{panic::AssertUnwindSafe, sync::Arc};

/// Diagnostic only: either fully observed final selection outcome is useful. Neither closes G3 grant acceptance.
pub(crate) async fn cache_without_collection(fixture: &mut Fixture) -> culprit_model::Result<()> {
    let mut probe = start_scalar_probe(fixture).await?;
    let outcome = Box::pin(
        AssertUnwindSafe(async {
            let actor = probe.actor();
            assert_eq!(probe.verify_resource_route(fixture).await?, actor.identity());
            let prime = probe.record(2, CacheExpectation::New).await;
            assert_context(&prime, ParameterValues::Same);
            fixture.start_actor().await?;
            fixture.await_holder_first_row().await?;
            fixture.pause().await?;
            assert!(fixture.outputs_are_held(), "the same original client stream remains held");
            let window = probe.observe_exact_cache_without_collection(&prime.context, &fixture.directory).await?;
            assert!(fixture.outputs_are_held(), "the original holder stream was not released or replaced");
            crate::test_support::save_cost_receipt(
                &fixture.directory,
                "no-memory-collection-control",
                &json!({
                    "diagnostic_completed":true,
                    "exact_original_window":window,
                    "original_cached_statement":prime.context,
                    "original_scalar_actor":actor.identity(),
                    "holder_stream_alive_before_and_after":true,
                    "holder_native_grant_sampled":false,
                    "canonical_memory_captures":0,"canonical_source_queries":0,
                    "replacement_scalar_executions":0,
                    "scalar_grant_acceptance_established":false,
                    "cache_removal_cause_established":false,
                    "native_cost_approved":false,
                    "paid_scalar_fixture_dispatch_caps":{
                        "preparation_including_own_session_setup":9,
                        "same_client_route_verification":1,
                        "original_prime_actual_capture_commands":3,
                        "prime_cache_metadata_and_binding":2,
                        "prime_metadata_reader_session_setup":1,
                        "exact_before_after_metadata_and_bindings":4,
                        "quiet_window_metadata_reader_session_setups":2,
                        "total":22,
                    },
                    "existing_grant_fixture_setup_actor_and_cleanup_separately_paid":true,
                }),
            )?;
            Ok::<_, culprit_model::Error>(())
        })
        .catch_unwind(),
    )
    .await;
    let retired = probe.retire().await;
    let (_, retired) = settled_scalar_outcome(fixture, outcome, retired)?;
    fixture.settle_scalar_actor(retired)?;
    crate::test_support::owned_case::require_active(&fixture.cancellation)
}

pub(crate) async fn source_phase_control(fixture: &mut Fixture) -> culprit_model::Result<()> {
    let mut probe = start_scalar_probe(fixture).await?;
    let outcome = Box::pin(
        AssertUnwindSafe(async {
            let actor = probe.actor();
            assert_eq!(probe.verify_resource_route(fixture).await?, actor.identity());
            let prime = probe.record(2, CacheExpectation::New).await;
            assert_context(&prime, ParameterValues::Same);
            fixture.start_actor().await?;
            fixture.await_holder_first_row().await?;
            fixture.pause().await?;
            assert!(fixture.outputs_are_held());
            let (admitted, database) = fixture.original_context()?;
            let observer =
                Arc::new(Pool::new(admitted.connection_config(database, "culprit-cache-phase-observer"), None));
            probe.observe_memory_source_phases(&prime.context, observer, &fixture.directory).await?;
            assert!(fixture.outputs_are_held());
            Ok::<_, culprit_model::Error>(())
        })
        .catch_unwind(),
    )
    .await;
    let retired = probe.retire().await;
    let (_, retired) = settled_scalar_outcome(fixture, outcome, retired)?;
    fixture.settle_scalar_actor(retired)?;
    crate::test_support::owned_case::require_active(&fixture.cancellation)
}
