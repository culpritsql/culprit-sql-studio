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
use std::{panic::AssertUnwindSafe, sync::Arc};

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
