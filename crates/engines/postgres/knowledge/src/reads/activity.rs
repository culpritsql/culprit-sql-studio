//! One held PostgreSQL session brackets the unfiltered client population with metadata and member probes.
use super::{
    native::{
        local_context::{self, Context},
        metadata,
    },
    recipes::{Releases, TELEMETRY, check_release},
};
use crate::{
    family::{
        activity_point::{BackendPoint, acquire},
        rights::ALL_STATS,
    },
    transaction_metadata::native_wait_class,
};
use culprit_model::{Error, ErrorCode, MeasurementScope, Result, SourceFailure, StateSourceCoverage, t};
use culprit_protocol::text_query::{QueryRead, ReadBinding};
use culprit_protocol::{
    CollectionBudget, CollectionStop,
    activity::{
        ActivityBlockingStatus, ActivityFrame, ActivityPopulation, ActivitySnapshotDescription, CountedSessions,
    },
};

pub const SOURCE: &str = "pg_stat_activity";

/// The session's own setup, two database and member bounds, and one activity frame.
/// Orders and counts take 1 to 3 ms more with 680 sessions. If somebody waits for a lock, the poll also goes once through
/// the server's locks: 11 to 13 ms with 5 waiting sessions and 40,000 locks, and never more than the family's limit.
pub(super) const LIMIT: CollectionBudget =
    CollectionBudget { max_snapshot_rows: 500, page_rows: 500, max_queries: 6, ..TELEMETRY };

pub async fn capture<R: QueryRead>(
    reader: &mut R,
    host: &str,
    port: u16,
    budget: &CollectionBudget,
    profile: Option<&dyn ReadBinding>,
    approved: Option<Releases>,
) -> Result<ActivityFrame<BackendPoint>> {
    if let Some(profile) = profile {
        profile.ensure_active()?;
    }
    let before = metadata::activity(reader, host, port).await?;
    check_release(approved, before.version)?;
    if before.version < 120_000 {
        return Err(Error::new(ErrorCode::Unsupported, t!("collection.unsupported")));
    }
    let owner = Context::observe(reader, &before).await?;
    if let Some(profile) = profile {
        let owner = owner.as_ref().ok_or_else(|| CollectionStop::SourceChanged.error())?;
        profile.bind_native(&owner.read_context()?, reader.connection_generation())?;
    }
    let limit = budget.max_snapshot_rows as usize;
    let sql = crate::backend_activity::poll_sql(before.version, limit + 1);
    let database_oid = before.database_oid_string();
    let read =
        acquire(&database_oid, culprit_postgres_portable::PROFILE.grammar(), limit, |cap| reader.query(&sql, cap))
            .await?;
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
        StateSourceCoverage::observed(SOURCE.into(), observations.len() as u32, visible && qualified && !read.limited)
            .with_unread_lock_waits(read.unread_lock_waits);
    if !completion.full_visibility {
        coverage = coverage.with_failure(Some(SourceFailure::missing(ALL_STATS)));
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
        counted: CountedSessions { waiting_for_lock: read.waiting_rows, ..CountedSessions::default() },
        observations: observations.len() as u32,
        coverage,
    };
    Ok(ActivityFrame { context, snapshot, rows: observations })
}

#[cfg(test)]
mod tests;
