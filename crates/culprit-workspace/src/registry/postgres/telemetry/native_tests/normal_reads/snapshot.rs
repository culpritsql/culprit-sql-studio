//! One owned child database isolates the native snapshot's one-plan positive from other tests' workload ranks.
use super::{case, specification};
use crate::ProviderReads as _;
use crate::registry::postgres::PostgresBinding as PostgresProvider;
use culprit_model::{error::Result, snapshot_options::SnapshotOptions};
use culprit_portable_roster::engine_ids;
use culprit_postgres_provider::native_test_support::{actor::Actor, inspection::quote_ident};
use culprit_protocol::{SourceShutdown, connection::ConnectionSpec};
use futures_util::FutureExt;
use std::{panic::AssertUnwindSafe, time::Duration};
use tokio_util::sync::CancellationToken;

const CASE_TIMEOUT: Duration = Duration::from_secs(90);
const FIXTURE_ACTOR_QUERY_CAP: u32 = 11;
const MAX_NATIVE_DATABASE_NAME_BYTES: usize = 63;

pub(super) async fn run() {
    let cancellation = CancellationToken::new();
    let base = specification(&cancellation).await;
    let mut fixture = SnapshotDatabase::new(base, cancellation.clone());
    let completed = case::finish(
        CASE_TIMEOUT,
        &cancellation,
        AssertUnwindSafe(async {
            fixture.prepare().await?;
            let provider = fixture.provider.as_ref().expect("prepared native snapshot source");
            let server = case::admitted(&cancellation, provider.probe()).await?;
            // The costliest statements are planned first, and under load that may be one of the setup's, without a plan.
            let options = SnapshotOptions { plans: 8, top_queries: 32, ..Default::default() };
            let read = case::admitted(&cancellation, provider.0.acquire("owned-normal-readers", &options)).await?;
            let snapshot = culprit_core::SnapshotAcquisition::from_postgres(read, &options)?
                .compose(provider.engine(), &culprit_postgres_provider::native_test_support::inspection::roster())?;
            Ok::<_, culprit_model::error::Error>((server, Box::new(snapshot)))
        })
        .catch_unwind(),
    )
    .await;
    // The body is joined on cancellation. Panic/error also reach the same original actors before returning.
    let source_shutdown = fixture.provider.as_ref().map(PostgresProvider::source_shutdown);
    let cleaned = Box::pin(fixture.close()).await;
    let queries = fixture.queries();
    eprintln!(
        "owned normal snapshot fixture {}",
        serde_json::json!({
            "native_retirement_and_child_drop_confirmed":cleaned,
            "fixture_actor_dispatches":queries,"fixture_actor_dispatch_cap":FIXTURE_ACTOR_QUERY_CAP,
            "ownership_admission_queries_including_setup":2,"original_provider_shutdown":source_shutdown.map(|state| format!("{state:?}")),
            "case_deadline_reached":completed.deadline_reached,
            "shared_statement_statistics_reset":false,"production_source_limits_changed":false,
        })
    );
    let result = match completed.value {
        Ok(result) => result,
        Err(panic) => std::panic::resume_unwind(panic),
    };
    let (server, snapshot) = result.unwrap();
    assert!(cleaned, "original source/actors must settle before the exact owned child can be dropped");
    assert_eq!(source_shutdown, Some(SourceShutdown::Quiescent));
    assert!(queries <= FIXTURE_ACTOR_QUERY_CAP);
    assert!(!completed.deadline_reached);
    assert_eq!(server.database, fixture.database);
    assert_eq!(snapshot.server.database, server.database);
    assert!(snapshot.identity.is_some());
    assert!(!snapshot.tables.is_empty(), "the real catalog must retain the owned fixture tables");
    let queries = &snapshot.workload.as_ref().expect("the statement statistics of the owned child").queries;
    assert!(
        queries.iter().any(|query| query.plan.is_some()),
        "the seeded native workload must traverse the original planning and parameterized table-metadata route: {:#?}, {:?}",
        queries.iter().map(|query| (query.total_time_ms, query.text.as_str())).collect::<Vec<_>>(),
        snapshot.sources,
    );
}

#[derive(Debug)]
enum ChildCommand {
    Create,
    Drop,
}

struct SnapshotDatabase {
    base: ConnectionSpec,
    database: String,
    cancellation: CancellationToken,
    admin: Option<Actor>,
    workload: Option<Actor>,
    provider: Option<PostgresProvider>,
    created: bool,
    acquiring: bool,
}
impl SnapshotDatabase {
    fn new(base: ConnectionSpec, cancellation: CancellationToken) -> Self {
        // The existing admission already checked this same cluster's native ownership nonce and loopback route.
        let database = format!("culprit_normal_{}", super::owned_fixture::owner());
        assert!(database.len() <= MAX_NATIVE_DATABASE_NAME_BYTES);
        Self {
            base,
            database,
            cancellation,
            admin: None,
            workload: None,
            provider: None,
            created: false,
            acquiring: false,
        }
    }

    async fn prepare(&mut self) -> Result<()> {
        let roster = culprit_postgres_provider::native_test_support::inspection::roster();
        let marker = format!("culprit_owned_{}", super::owned_fixture::owner());
        let admin_connector = {
            let owner = roster.require(&engine_ids::POSTGRES).unwrap();
            culprit_postgres_provider::native_test_support::inspection::connector(&self.base, owner)
        }?;
        self.acquiring = true;
        self.admin = Some(
            Actor::open(
                &admin_connector,
                self.base.database.as_ref().expect("admitted native database"),
                &marker,
                "fixture-normal-database",
                &self.cancellation,
            )
            .await?,
        );
        self.acquiring = false;
        self.control_child(ChildCommand::Create).await?;
        let mut selected = self.base.copy_with_credentials();
        selected.database = Some(self.database.clone());
        let workload_connector = {
            let owner = roster.require(&engine_ids::POSTGRES).unwrap();
            culprit_postgres_provider::native_test_support::inspection::connector(&selected, owner)
        }?;
        self.acquiring = true;
        self.workload = Some(
            Actor::open(&workload_connector, &self.database, &marker, "fixture-normal-workload", &self.cancellation)
                .await?,
        );
        self.acquiring = false;
        let workload = self.workload.as_mut().unwrap();
        for sql in [
            "CREATE EXTENSION pg_stat_statements",
            "CREATE TABLE public.native_plan_rows(id integer PRIMARY KEY,value integer NOT NULL)",
            "INSERT INTO public.native_plan_rows VALUES(1,3),(2,6),(3,9)",
            "ANALYZE public.native_plan_rows",
        ] {
            workload.execute(sql).await?;
        }
        // One real own query. Its inferred integer parameter is generically plannable without executing a plan.
        workload.start_workload("SELECT sum(value) FROM public.native_plan_rows WHERE id>0".into())?;
        workload.settle().await?;
        if !workload.retire().await {
            return Err(culprit_model::error_detail::CollectionStop::CancellationUnconfirmed.error());
        }
        self.provider = Some(PostgresProvider::new(&selected)?);
        Ok(())
    }

    async fn control_child(&mut self, command: ChildCommand) -> Result<()> {
        let database = quote_ident(&self.database);
        let sql = match command {
            ChildCommand::Create => format!("CREATE DATABASE {database}"),
            ChildCommand::Drop => format!("DROP DATABASE {database}"),
        };
        let admin = self.admin.as_mut().expect("the original admin controls the child database");
        let started = std::time::Instant::now();
        let result = admin.execute(&sql).await;
        let failure = result.as_ref().err();
        eprintln!(
            "owned normal database control {}",
            serde_json::json!({
                "stage": format!("{command:?}"),
                "elapsed_ms": started.elapsed().as_millis(),
                "control_limit_ms": culprit_postgres_provider::native_test_support::actor::CONTROL_TIMEOUT.as_millis(),
                "stop": failure.map(culprit_protocol::CollectionStop::from_error),
                "native_code": failure.and_then(|error| error.diagnostic()?.native_code()).map(|code| code.to_string()),
            })
        );
        result?;
        self.created = matches!(command, ChildCommand::Create);
        Ok(())
    }

    async fn close(&mut self) -> bool {
        let mut settled = !self.acquiring
            && self.provider.as_ref().is_none_or(|provider| provider.source_shutdown() == SourceShutdown::Quiescent);
        if let Some(workload) = &mut self.workload {
            settled &= workload.retire().await;
        }
        // Uncertainty or a cancelled fixture admits no cleanup SQL. The existing owned supervisor still tears down
        // the disposable container; no FORCE, replacement backend or shared-statistics reset heals lost ownership.
        if self.created && settled && !self.cancellation.is_cancelled() {
            settled = self.control_child(ChildCommand::Drop).await.is_ok();
        }
        if let Some(admin) = &mut self.admin {
            settled &= admin.retire().await;
        }
        settled && !self.created
    }

    fn queries(&self) -> u32 {
        self.admin.as_ref().map_or(0, |actor| actor.queries) + self.workload.as_ref().map_or(0, |actor| actor.queries)
    }
}
