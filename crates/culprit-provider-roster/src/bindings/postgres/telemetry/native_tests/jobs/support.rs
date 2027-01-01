use super::super::owned_fixture;
use culprit_core::telemetry::*;
use culprit_model::coverage::SourceState;
use culprit_model::{coverage::StateSourceCoverage, time::SourceContinuity};
use culprit_pgwire_host::{NativeRead, QueryRead, ReadSession};
use culprit_postgres_host::native::recipes::Route;
use culprit_postgres_knowledge::timescale::jobs::evidence::{
    TIMESCALE_JOB_RUNS_SOURCE, TimescaleContinuousAggregate, TimescaleJobRun, TimescaleJobState, TimescaleJobsSnapshot,
};
use culprit_postgres_provider::native_test_support::case;
use culprit_protocol::connection::ConnectionSpec;
use culprit_protocol::text_query::MeteredQuery as _;
use culprit_protocol::{CollectionBudget, CollectionSubject, SourceShutdown, TelemetryStream};
use futures_util::{FutureExt, future::LocalBoxFuture};
use std::{collections::BTreeMap, panic::AssertUnwindSafe, time::Duration};
use tokio_util::sync::CancellationToken;

pub(super) const CASE_TIMEOUT: Duration = Duration::from_secs(20);
pub(super) const PRIVATE_ERROR: &str = "culprit-jobs-private-error-canary";
pub(super) const PRIVATE_CONFIG: &str = "culprit-jobs-private-config-canary";

pub(super) struct Fixture {
    pub admin: ConnectionSpec,
    pub limited: ConnectionSpec,
    pub jobs: BTreeMap<String, String>,
}

pub(super) fn request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Jobs),
        budget: Route::Jobs.bounded(&CollectionBudget::default()),
    }
}

pub(super) async fn owned_spec(database: &str) -> ConnectionSpec {
    owned_fixture::specification(database, request().budget).await
}

impl Fixture {
    pub(super) async fn open() -> Self {
        Self::with_admin(|fixture, _, _| Box::pin(async move { fixture })).await
    }

    /// Keep the existing fixture reader through the oracle interval, then close it before returning or unwinding.
    pub(super) async fn with_admin<T>(
        body: for<'a> fn(Self, &'a mut ReadSession, &'a CancellationToken) -> LocalBoxFuture<'a, T>,
    ) -> T {
        let roster = culprit_postgres_provider::native_test_support::inspection::roster();
        let admin = owned_spec("culprit_timescale").await;
        // Fixture-oracle work has its own existing case deadline; the source retains its five-second budget.
        let admin_budget =
            CollectionBudget { total_timeout_ms: CASE_TIMEOUT.as_millis().try_into().unwrap(), ..request().budget };
        let mut reader = ReadSession::new(
            {
                let owner = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
                culprit_postgres_provider::native_test_support::inspection::connector(&admin, owner)
            }
            .unwrap(),
            admin_budget,
        );
        let cancellation = CancellationToken::new();
        let completed = case::finish(
            CASE_TIMEOUT,
            &cancellation,
            AssertUnwindSafe(async {
                let fixture = Self::read(admin, &mut reader).await;
                body(fixture, &mut reader, &cancellation).await
            })
            .catch_unwind(),
        )
        .await;
        let shutdown = reader.close().await;
        eprintln!(
            "owned jobs fixture admin_queries={} shutdown={shutdown:?}; source work is accounted separately",
            reader.queries()
        );
        let value = completed.value.unwrap_or_else(|panic| std::panic::resume_unwind(panic));
        assert_eq!(shutdown, SourceShutdown::Quiescent);
        assert_settled(&culprit_core::telemetry::ReadWorkMetrics::from(reader.metrics().unwrap()), reader.queries());
        assert!(!completed.deadline_reached, "owned jobs case exceeded its existing absolute deadline");
        value
    }

    async fn read(admin: ConnectionSpec, reader: &mut ReadSession) -> Self {
        let rows = reader
            .query("SELECT kind,job_id::text AS job_id FROM culprit_jobs_test.fixture_jobs ORDER BY kind", 3)
            .await
            .expect("supervisor-prepared paused jobs");
        let jobs =
            rows.iter().map(|row| (row.text("kind").unwrap(), row.text("job_id").unwrap())).collect::<BTreeMap<_, _>>();
        assert_eq!(jobs.keys().map(String::as_str).collect::<Vec<_>>(), vec!["admin", "limited"]);
        assert!(jobs.values().all(|id| id.parse::<u32>().is_ok_and(|id| id > 0)));
        let mut limited = admin.copy_with_credentials();
        limited.user = Some(std::env::var("CULPRIT_SMOKE_LIMITED_USER").expect("owned limited login"));
        limited.password = Some(std::env::var("CULPRIT_SMOKE_LIMITED_PASSWORD").expect("owned limited secret").into());
        Self { admin, limited, jobs }
    }
}

pub(super) struct Captured {
    pub manifest: CollectionManifest,
    pub snapshot: TimescaleJobsSnapshot<culprit_core::Observation>,
}

pub(super) async fn capture(specification: &ConnectionSpec, request: CollectionRequest) -> Captured {
    capture_with_cancellation(specification, request, &CancellationToken::new()).await
}

pub(super) async fn capture_with_cancellation(
    specification: &ConnectionSpec,
    request: CollectionRequest,
    cancellation: &CancellationToken,
) -> Captured {
    let captured = owned_fixture::capture(specification, request, cancellation).await;
    let source = captured.source();
    let observations = captured
        .records
        .iter()
        .map(|exported| {
            assert_eq!(exported.record.stream(), TelemetryStream::OperationalSamples);
            let TelemetryRecord::Operational(row) = &exported.record else { panic!("native job point") };
            row.clone()
        })
        .collect();
    use culprit_core::facts::EngineFact;
    use culprit_postgres_knowledge::facts::PostgresFact;
    let EngineFact::Postgres(PostgresFact::TimescaleJobs { snapshot, read_complete: true }) =
        EngineFact::jobs_from_source(source, observations, true).unwrap()
    else {
        panic!("complete Timescale inventory")
    };
    let snapshot = *snapshot;
    assert!(snapshot.is_valid());
    assert_eq!(snapshot.context.target, source.target);
    assert_eq!(snapshot.context.partition, source.partition);
    assert!(snapshot.context.has_qualified_local_owner());
    assert_eq!(source.continuity, SourceContinuity::Unverified);
    assert_eq!(snapshot.sources, source.observation.snapshot().unwrap().sources);
    Captured { manifest: captured.manifest, snapshot }
}

pub(super) fn assert_settled(metrics: &ReadWorkMetrics, queries: u32) {
    owned_fixture::assert_settled(metrics, queries);
}

pub(super) fn state<'a>(
    snapshot: &'a TimescaleJobsSnapshot<culprit_core::Observation>,
    id: &str,
) -> &'a TimescaleJobState {
    let mut matches = snapshot.observations.iter().filter_map(|row| match &row.body {
        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
            culprit_postgres_knowledge::facts::PostgresFact::TimescaleJobState(point),
        )) if point.job_id == id => Some(point.as_ref()),
        _ => None,
    });
    let point = matches.next().expect("original fixture job state");
    assert!(matches.next().is_none());
    point
}

pub(super) fn runs<'a>(
    snapshot: &'a TimescaleJobsSnapshot<culprit_core::Observation>,
    id: &str,
) -> Vec<&'a TimescaleJobRun> {
    snapshot
        .observations
        .iter()
        .filter_map(|row| match &row.body {
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
                culprit_postgres_knowledge::facts::PostgresFact::TimescaleJobRun(point),
            )) if point.job_id == id => Some(point.as_ref()),
            _ => None,
        })
        .collect()
}

pub(super) fn aggregates(
    snapshot: &TimescaleJobsSnapshot<culprit_core::Observation>,
) -> impl Iterator<Item = &TimescaleContinuousAggregate> {
    snapshot.observations.iter().filter_map(|row| match &row.body {
        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
            culprit_postgres_knowledge::facts::PostgresFact::TimescaleContinuousAggregate(point),
        )) => Some(point.as_ref()),
        _ => None,
    })
}

pub(super) fn coverage<'a>(
    snapshot: &'a TimescaleJobsSnapshot<culprit_core::Observation>,
    source: &str,
) -> &'a StateSourceCoverage {
    snapshot.sources.iter().find(|entry| entry.source == source).expect("original native source coverage")
}

/// What was tried here is what a schedule sends: this version of the read, approved for the release of the fixture.
pub(super) fn assert_approved() {
    const RECIPE: &str = "postgres.timescale-jobs";
    let recipe = crate::postgres::recipes::declarations().into_iter().find(|recipe| recipe.id == RECIPE).unwrap();
    let RecipeAdmission::BuiltinSafety(policy) = recipe.admission else { panic!("nobody has approved {RECIPE}") };
    let approval = (policy.id.as_str(), policy.version, policy.recipe_version);
    assert_eq!(approval, ("postgres.timescale-jobs.native-safety", 3, 6));
    crate::postgres::builtin_safety::verify_native(&policy, 170_011).unwrap();
}

/// The owner of the database sees the runs of every job.
pub(super) fn assert_every_run_is_shown(snapshot: &TimescaleJobsSnapshot<culprit_core::Observation>) {
    let runs = coverage(snapshot, TIMESCALE_JOB_RUNS_SOURCE);
    assert_eq!((runs.state, runs.complete_scope, &runs.missing_right), (SourceState::Collected, true, &None));
}
