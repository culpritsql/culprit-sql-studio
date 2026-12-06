//! One held PostgreSQL session brackets the unfiltered client population with metadata and member probes.
use crate::native::{
    local_context::{self, Context},
    metadata,
};
use culprit_model::{Error, ErrorCode, MeasurementScope, Result, StateSourceCoverage, t};
use culprit_pgwire_host::{Connector, NativeRead, QueryRead, ReadSession};
use culprit_postgres_knowledge::{
    family::{
        activity::query_for_version,
        activity_point::{BackendPoint, acquire},
    },
    transaction_metadata::native_wait_class,
};
use culprit_protocol::{
    CollectionBudget, CollectionStop, NativeReadContext, SourceShutdown,
    activity::{ActivityBlockingStatus, ActivityFrame, ActivityPopulation, ActivitySnapshotDescription},
};
use culprit_read::{ClientReadMetrics, NativeFrozenCapture, NativeProfileGuard};

const MAX_BASELINE_ROWS: u32 = 500;
const MAX_BASELINE_QUERIES: u32 = 6; // Owned setup, two database/member bounds and one Activity projection.
pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    let mut budget = requested.clone();
    budget.max_snapshot_rows = budget.max_snapshot_rows.min(MAX_BASELINE_ROWS);
    budget.page_rows = budget.page_rows.min(MAX_BASELINE_ROWS);
    budget.max_queries = budget.max_queries.min(MAX_BASELINE_QUERIES);
    budget.statement_timeout_ms = budget.statement_timeout_ms.min(1_000);
    budget.total_timeout_ms = budget.total_timeout_ms.min(5_000);
    budget
}
pub struct ActivityReader<R = ReadSession> {
    io: R,
    host: String,
    port: u16,
    budget: CollectionBudget,
    profile: Option<NativeProfileGuard>,
    required_major: Option<u32>,
    observed: Option<NativeReadContext>,
}
impl ActivityReader {
    pub(crate) fn new(
        connector: Connector,
        budget: CollectionBudget,
        profile: Option<NativeProfileGuard>,
        required_major: Option<u32>,
    ) -> Self {
        let host = connector.host.clone();
        let port = connector.port;
        let mut io = ReadSession::new(connector, budget.clone());
        if let Some(guard) = &profile {
            io = io.with_profile(guard.clone());
        }
        Self { io, host, port, budget, profile, required_major, observed: None }
    }
}
#[cfg(any(test, feature = "native-test-support"))]
impl<R> ActivityReader<R> {
    pub fn fixture(io: R, budget: CollectionBudget) -> Self {
        Self {
            io,
            host: "fixture.invalid".into(),
            port: 9,
            budget,
            profile: None,
            required_major: None,
            observed: None,
        }
    }
}
#[async_trait::async_trait]
impl<R: NativeRead> NativeFrozenCapture for ActivityReader<R> {
    type Frame = ActivityFrame<BackendPoint>;
    type Work = ClientReadMetrics;
    async fn observe(&mut self) -> Result<Self::Frame> {
        let frame =
            capture(&mut self.io, &self.host, self.port, &self.budget, self.profile.as_ref(), self.required_major)
                .await?;
        self.observed = Some(frame.context.clone());
        Ok(frame)
    }
    async fn verify(&mut self) -> Result<bool> {
        let Some(context) = &self.observed else {
            return Ok(false);
        };
        if let Some(profile) = &self.profile {
            profile.verify_final(context, self.io.connection_generation())?;
        }
        Ok(true)
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<ClientReadMetrics> {
        self.io.metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}

pub async fn capture<R: QueryRead>(
    reader: &mut R,
    host: &str,
    port: u16,
    budget: &CollectionBudget,
    profile: Option<&NativeProfileGuard>,
    required_major: Option<u32>,
) -> Result<ActivityFrame<BackendPoint>> {
    if let Some(profile) = profile {
        profile.ensure_active()?;
    }
    let before = metadata::activity(reader, host, port).await?;
    if before.version < 120_000 {
        return Err(Error::new(ErrorCode::Unsupported, t!("collection.unsupported")));
    }
    if required_major.is_some_and(|major| before.version / 10_000 != major) {
        return Err(CollectionStop::SourceChanged.error());
    }
    let owner = Context::observe(reader, &before).await?;
    if let Some(profile) = profile {
        let owner = owner.as_ref().ok_or_else(|| CollectionStop::SourceChanged.error())?;
        profile.bind_native(&owner.read_context()?, reader.connection_generation())?;
    }
    let limit = budget.max_snapshot_rows as usize;
    let sql = query_for_version(before.version, limit + 1);
    let database_oid = before.database_oid_string();
    let read = acquire(&database_oid, limit, |cap| reader.query(&sql, cap)).await?;
    if read.records.iter().any(|(row, _)| {
        row.text("backend_type").as_deref() != Some("client backend")
            || row.text("database_oid").as_deref() != Some(database_oid.as_str())
    }) {
        return Err(CollectionStop::SourceChanged.error());
    }
    let completion = local_context::complete(reader, host, port, &before, owner.as_ref()).await?;
    let visible = completion.full_visibility
        && read.records.iter().all(|(row, actor)| actor.is_some() && row.text("state").as_deref() != Some("disabled"));
    let context = completion.context;
    if let Some(profile) = profile {
        profile.verify_final(&context, reader.connection_generation())?;
    }
    let qualified = context.has_qualified_local_owner();
    let mut observations: Vec<_> = read.records.into_iter().filter_map(|(_, point)| point).collect();
    for row in &mut observations {
        row.blocking_status = ActivityBlockingStatus::Unknown;
        if let Some(wait) = &mut row.wait {
            wait.class = native_wait_class(wait.native_type.as_deref()).or(wait.class);
        }
    }
    let source = "pg_stat_activity";
    let mut coverage =
        StateSourceCoverage::observed(source.into(), observations.len() as u32, visible && qualified && !read.limited);
    if !completion.full_visibility {
        coverage.error_code = Some(ErrorCode::PermissionDenied);
    }
    if read.limited {
        coverage.stopped = Some(CollectionStop::RowLimit);
    } else if !visible || !qualified {
        coverage.stopped = Some(CollectionStop::SourceUnavailable);
    }
    let snapshot = ActivitySnapshotDescription {
        database_writable: context.database_writable,
        epoch: Some(before.activity_epoch()),
        observed_from: context.observed_from.clone(),
        observed_until: context.observed_until.clone(),
        at: read.observed_at,
        scope: MeasurementScope::Database,
        population: ActivityPopulation::ClientBackends,
        native_rows: read.native_rows,
        observations: observations.len() as u32,
        coverage,
    };
    Ok(ActivityFrame { context, snapshot, rows: observations })
}
