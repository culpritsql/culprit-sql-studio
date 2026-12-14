//! One held PostgreSQL session brackets the unfiltered client population with metadata and member probes.
use super::native::{
    local_context::{self, Context},
    metadata,
};
use crate::{
    family::{
        activity::query_for_version,
        activity_point::{BackendPoint, acquire},
    },
    transaction_metadata::native_wait_class,
};
use culprit_model::{Error, ErrorCode, MeasurementScope, Result, StateSourceCoverage, t};
use culprit_protocol::text_query::{QueryRead, ReadBinding};
use culprit_protocol::{
    CollectionBudget, CollectionStop,
    activity::{ActivityBlockingStatus, ActivityFrame, ActivityPopulation, ActivitySnapshotDescription},
};

pub const SOURCE: &str = "pg_stat_activity";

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

pub async fn capture<R: QueryRead>(
    reader: &mut R,
    host: &str,
    port: u16,
    budget: &CollectionBudget,
    profile: Option<&dyn ReadBinding>,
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
    let mut coverage =
        StateSourceCoverage::observed(SOURCE.into(), observations.len() as u32, visible && qualified && !read.limited);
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
