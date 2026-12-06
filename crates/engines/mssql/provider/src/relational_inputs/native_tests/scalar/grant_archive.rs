//! The native fixture owns the application and all retirement. The host qualifies and archives each capture.
use super::grant_control::{
    after_holder_cleanup, native_wait_fits_controller_window, settled_scalar_outcome, start_scalar_probe,
};
use super::*;
use crate::{
    MssqlProvider,
    activity::memory::native_tests::{CONTROL_TIMEOUT, fixture::Fixture},
    test_support::owned_case,
};
use culprit_model::{NativeActivityIdentity, Result};
use culprit_mssql_knowledge::{
    plan_cache::runtime::CachedStatementContext, resources::session_read::NativeReadSettlement,
};
use culprit_plans::plan_compare::NativeRuntimeInputRelation;
use culprit_protocol::CollectionStop;
use culprit_read::cancellation::CollectionCancellation;
use futures_util::future::LocalBoxFuture;
use std::{
    path::Path,
    time::{Duration, Instant},
};
use tokio::sync::Notify;

#[derive(Clone, Copy)]
pub enum ScalarGrantPoint {
    Holder,
    Waiter,
    RetainedPlan,
}

pub struct ScalarGrantWait {
    pub requested_kibibytes: u64,
    pub wait_ms: u64,
}

pub struct ScalarGrantComparison<'a> {
    pub original: &'a MssqlPlan,
    pub counterpart: &'a MssqlPlan,
    pub statement: &'a CachedStatementContext,
    pub controller_window: Duration,
}

#[async_trait::async_trait(?Send)]
pub trait ScalarGrantArchive {
    fn read_receipt(work: crate::SourceReadMetrics) -> serde_json::Value;
    async fn capture(
        &mut self,
        provider: MssqlProvider,
        point: ScalarGrantPoint,
        cancellation: &CollectionCancellation,
    ) -> Result<NativeReadSettlement>;
    async fn holder(&mut self, session: &NativeActivityIdentity, directory: &Path) -> Result<u64>;
    async fn waiter(
        &mut self,
        session: &NativeActivityIdentity,
        statement: &CachedStatementContext,
    ) -> Result<ScalarGrantWait>;
    fn waiter_captured(&self, directory: &Path) -> Result<()>;
    async fn retained_plan(&mut self, statement: &CachedStatementContext) -> Result<()>;
    fn comparison_recorded(&self, directory: &Path, comparison: ScalarGrantComparison<'_>) -> Result<()>;
    async fn verify_waiter(&mut self) -> Result<()>;
    async fn replay(&mut self, directory: &Path, comparison: ScalarGrantComparison<'_>) -> Result<()>;
}

struct Episode {
    original: Box<RecordedRun>,
    counterpart: Box<RecordedRun>,
    controller_window: Duration,
}

impl Episode {
    fn comparison(&self) -> ScalarGrantComparison<'_> {
        ScalarGrantComparison {
            original: &self.original.plan,
            counterpart: &self.counterpart.plan,
            statement: &self.original.context,
            controller_window: self.controller_window,
        }
    }
}

pub(crate) async fn prove<A: ScalarGrantArchive>(fixture: &mut Fixture, archive: &mut A) -> Result<()> {
    let cancellation = fixture.cancellation.clone();
    let mut probe = start_scalar_probe(fixture, A::read_receipt).await?;
    let actor = probe.actor();
    let outcome = AssertUnwindSafe(capture_episode(fixture, &mut probe, archive)).catch_unwind().await;
    let retired = probe.retire().await;
    let (episode, retired) = settled_scalar_outcome(fixture, outcome, retired)?;
    owned_case::require_active(&cancellation)?;
    let (admitted, database) = fixture.original_context()?;
    fixture::verify_actor_count(admitted, database, &actor, 0, &cancellation).await;
    archive.replay(&fixture.directory, episode.comparison()).await?;
    owned_case::require_active(&cancellation)?;
    fixture.settle_scalar_actor(retired)?;
    Ok(())
}

fn capture_episode<'a>(
    fixture: &'a mut Fixture,
    probe: &'a mut Probe,
    archive: &'a mut impl ScalarGrantArchive,
) -> LocalBoxFuture<'a, Result<Box<Episode>>> {
    Box::pin(async move {
        let cancellation = fixture.cancellation.clone();
        owned_case::require_active(&cancellation)?;
        let actor = probe.actor();
        let actor_id = actor.identity();
        assert_eq!(probe.verify_resource_route(fixture).await?, actor_id);
        let prime = probe.record(2, CacheExpectation::New).await;
        assert_context(&prime, ParameterValues::Same);
        fixture.start_actor().await?;
        fixture.pause().await?;
        owned_case::require_active(&cancellation)?;
        probe
            .observe_original_cache_context(
                &prime.context,
                &fixture.directory,
                "cache-after-holder-before-memory-source",
            )
            .await?;

        let native_work = probe.native_work();
        let driver = probe.capture_provider();
        capture_original(archive, driver, ScalarGrantPoint::Holder, &cancellation, &native_work).await?;
        let holder = fixture.session(0)?.clone();
        let demand = archive.holder(&holder, &fixture.directory).await?;
        probe
            .observe_current_cache_context(
                &prime.context,
                &fixture.directory,
                "cache-after-memory-source-before-original",
            )
            .await?;

        assert!(fixture.outputs_are_held());
        fixture.record_observed_request_demand(holder, demand)?;
        fixture.require_next_demand()?;
        let submitting = Notify::new();
        let diagnostic_directory = fixture.directory.clone();
        let driver = probe.capture_provider();
        let (executed, captured) = tokio::join!(
            AssertUnwindSafe(async {
                let started = Instant::now();
                let original = probe
                    .record_native_notifying(
                        1,
                        CacheExpectation::Reused(&prime.context),
                        &submitting,
                        Some(&diagnostic_directory),
                    )
                    .await;
                (original, started.elapsed())
            })
            .catch_unwind()
            .inspect(|outcome| owned_case::cancel_after_panic(outcome, &cancellation)),
            capture_waiter_and_release(fixture, archive, driver, &submitting, &actor_id, &prime.context, &native_work,),
        );
        let (original, controller_window) = match executed {
            Ok(run) => run,
            Err(original) => std::panic::resume_unwind(original),
        };
        let observed_wait_ms = match captured {
            Ok(result) => result?,
            Err(original) => std::panic::resume_unwind(original),
        };

        assert_context(&original, ParameterValues::Different);
        owned_case::require_active(&cancellation)?;
        capture_original(
            archive,
            probe.capture_provider(),
            ScalarGrantPoint::RetainedPlan,
            &cancellation,
            &native_work,
        )
        .await?;
        archive.retained_plan(&original.context).await?;

        let (admitted, database) = fixture.original_context()?;
        let actor_verifier = native_work.reader();
        fixture::verify_actor_count(admitted, database, &actor, 1, &cancellation).await;
        actor_verifier.closed(SourceShutdown::Quiescent);

        // Only the original holder drain changed between the two native executions.
        owned_case::require_active(&cancellation)?;
        let counterpart = probe.record_native(1, CacheExpectation::Reused(&original.context)).await;
        let episode = Box::new(Episode { original, counterpart, controller_window });
        archive.comparison_recorded(&fixture.directory, episode.comparison())?;
        require_native_wait_window(&episode.original, observed_wait_ms, controller_window);
        require_unchanged_execution(&episode.original, &episode.counterpart);
        archive.verify_waiter().await?;
        Ok(episode)
    })
}

async fn capture_original(
    archive: &mut impl ScalarGrantArchive,
    driver: MssqlProvider,
    point: ScalarGrantPoint,
    cancellation: &CollectionCancellation,
    native_work: &probe::NativeWork,
) -> Result<()> {
    let reader = native_work.reader();
    let settlement = archive.capture(driver, point, cancellation).await?;
    reader.captured(settlement)
}

fn capture_waiter_and_release<'a>(
    fixture: &'a mut Fixture,
    archive: &'a mut impl ScalarGrantArchive,
    driver: MssqlProvider,
    submitting: &'a Notify,
    actor: &'a NativeActivityIdentity,
    statement: &'a CachedStatementContext,
    native_work: &'a probe::NativeWork,
) -> LocalBoxFuture<'a, std::thread::Result<Result<u64>>> {
    Box::pin(async move {
        let captured = AssertUnwindSafe(Box::pin(capture_waiter(
            fixture,
            archive,
            driver,
            submitting,
            actor,
            statement,
            native_work,
        )))
        .catch_unwind()
        .await;
        let drained = AssertUnwindSafe(Box::pin(fixture.drain_original_holder()))
            .catch_unwind()
            .await
            .map(|result| result.map(|_| ()));
        let captured = match captured {
            Ok(Ok(wait_ms)) => Ok(archive.waiter_captured(&fixture.directory).map(|()| wait_ms)),
            other => other,
        };
        after_holder_cleanup(captured, drained)
    })
}

async fn capture_waiter(
    fixture: &mut Fixture,
    archive: &mut impl ScalarGrantArchive,
    driver: MssqlProvider,
    submitting: &Notify,
    actor: &NativeActivityIdentity,
    statement: &CachedStatementContext,
    native_work: &probe::NativeWork,
) -> Result<u64> {
    let cancellation = fixture.cancellation.clone();
    owned_case::until_cancelled(&cancellation, async {
        tokio::time::timeout(CONTROL_TIMEOUT, submitting.notified()).await.map_err(|_| CollectionStop::TimedOut.error())
    })
    .await?;
    capture_original(archive, driver, ScalarGrantPoint::Waiter, &cancellation, native_work).await?;
    // The held stream is released only after the exact sealed holder and waiter have been qualified.
    let waiter = archive.waiter(actor, statement).await?;
    fixture.record_observed_request_demand(actor.clone(), waiter.requested_kibibytes)?;
    Ok(waiter.wait_ms)
}

/// Concrete future and response sizes for the fixture's owned phases, without polling any native work.
#[cfg(feature = "native-test-support")]
pub fn scalar_grant_future_sizes<A: ScalarGrantArchive + 'static>() -> [(usize, usize); 3] {
    use std::{future::Future, mem::size_of};
    fn sizes<Inputs, F: Future>(_: impl FnOnce(Inputs) -> F) -> (usize, usize) {
        (size_of::<F>(), size_of::<F::Output>())
    }

    type WaiterInputs<A> = (
        &'static mut Fixture,
        &'static mut A,
        MssqlProvider,
        &'static Notify,
        &'static NativeActivityIdentity,
        &'static CachedStatementContext,
        &'static probe::NativeWork,
    );

    [
        sizes(|(fixture, probe, archive): (&'static mut Fixture, &'static mut Probe, &'static mut A)| {
            capture_episode(fixture, probe, archive)
        }),
        sizes(|(fixture, archive, driver, submitting, actor, statement, work): WaiterInputs<A>| {
            capture_waiter(fixture, archive, driver, submitting, actor, statement, work)
        }),
        sizes(|(fixture, archive, driver, submitting, actor, statement, work): WaiterInputs<A>| {
            capture_waiter_and_release(fixture, archive, driver, submitting, actor, statement, work)
        }),
    ]
}

fn require_native_wait_window(original: &RecordedRun, sampled_wait_ms: u64, window: Duration) {
    let native_wait_ms = original.plan.facts().memory_grant_wait_ms.expect("the completed native grant wait");
    assert!(
        native_wait_fits_controller_window(native_wait_ms, sampled_wait_ms, window),
        "native grant wait {native_wait_ms}ms must cover the sampled {sampled_wait_ms}ms and fit the same controller's {window:?} window"
    );
}

fn require_unchanged_execution(original: &RecordedRun, counterpart: &RecordedRun) {
    assert_eq!(original.context.identity.key().unwrap(), counterpart.context.identity.key().unwrap());
    assert_eq!(original.result, counterpart.result);
    let pair = native_runtime_pair(&original.plan, &counterpart.plan);
    assert_eq!(pair.relation(), NativeRuntimeInputRelation::Same);
    for physical in ["Index Seek", "Key Lookup"] {
        let before = original.operator(physical);
        let after = counterpart.operator(physical);
        assert_eq!(before.object, after.object);
        assert_eq!(before.facts().table_alias, after.facts().table_alias);
        assert_eq!(before.act_rows, after.act_rows);
        assert_eq!(before.act_executions, after.act_executions);
        assert!(before.act_executions.is_some_and(|count| count.is_finite() && count > 0.0));
        assert_eq!(before.facts().parallel_operator, Some(false));
        assert_eq!(after.facts().parallel_operator, Some(false));
        assert_eq!(original.logical_reads(physical), counterpart.logical_reads(physical));
    }
    assert!(original.logical_reads("Key Lookup") >= 1000.0);
    let before_wait = original
        .plan
        .facts()
        .memory_grant_wait_ms
        .filter(|value| value.is_finite() && *value > 0.0)
        .expect("positive native original grant-admission delay");
    let after_wait = counterpart
        .plan
        .facts()
        .memory_grant_wait_ms
        .filter(|value| value.is_finite() && *value >= 0.0)
        .expect("the counterpart must record its own grant delay; unavailable is never zero");
    assert!(
        after_wait < before_wait,
        "the owned holder-drain control must actually reduce native admission delay while access work stays fixed"
    );
    // The native admission-delay comparison is separate from total elapsed time or an exclusive cause.
    for plan in [&original.plan, &counterpart.plan] {
        let insights = native_insights(plan).items;
        let contexts =
            insights.iter().filter(|insight| insight.rule.as_str() == "parameter-context").collect::<Vec<_>>();
        let [insight] = contexts.as_slice() else { panic!("one real native parameter-context explanation") };
        assert_eq!(insight.severity, Severity::Low);
        assert_eq!(insight.impact, 0.0);
        assert_eq!(insight.fix, culprit_model::t!("insight.parameter_context.fix"));
        assert!(insight.fix_sql.is_none());
    }
    let compared = {
        let [a, b] = plan_capture::scope().open_pair(&original.plan, &counterpart.plan).unwrap();
        culprit_plans::plan_compare::compare_native_pair_in(
            pair,
            a,
            b,
            "Original queue",
            "Holder released",
            Default::default(),
        )
        .unwrap()
    };
    assert!(
        compared.scenarios.iter().all(|scenario| scenario.kind != culprit_plans::ScenarioKind::Parameters),
        "equal native inputs with the same lookup work must not invent a lookup-to-scan/reuse intervention"
    );
}
