//! One installed-view acquisition for scans and retained job diagnostics. No job or policy is executed.
#[cfg(test)]
use super::Row;
use super::{QueryRead, invalid, local_context, metadata};
use crate::reads::recipes::{Releases, TELEMETRY, check_release};
#[cfg(test)]
use crate::timescale::jobs::evidence::{
    TimescaleJobProcedure, TimescaleJobProcedureOrigin, TimescaleJobRunVisibility, TimescaleJobState,
    TimescaleJobTimestamp, TimescaleJobViewCapability,
};
use crate::timescale::jobs::{
    self, JOB_RUNS,
    acquisition::{JobRead, JobRow, JobValue},
    evidence::{
        self, MAX_JOB_RUN_ROWS, MAX_JOB_STATE_ROWS, MAX_TIMESCALE_CONTINUOUS_AGGREGATE_ROWS,
        MAX_TIMESCALE_JOB_OBSERVATIONS, SchedulerRow, TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE,
        TIMESCALE_JOB_RUNS_SOURCE, TIMESCALE_JOBS_SOURCE, TimescaleJobPoint, TimescaleJobRunWindow,
        TimescaleJobViewKind, TimescaleJobViewState, TimescaleMaterializationObjective,
    },
};
use culprit_model::{
    Result, StateSourceCoverage,
    coverage::{HiddenRows, SourcePart},
    error::{DeclaredRight, Held},
};
use culprit_protocol::{CollectionBudget, CollectionStop, NativeRow, text_query::ReadBinding};

#[cfg(test)]
use std::collections::BTreeMap;
mod continuous_aggregates;
use crate::timescale::jobs::evidence::decode;
mod discovery;
mod sql;
use discovery::Discovery;
pub(in crate::reads) use sql::statements;

// Ten native statements suffice normally. Reserve the eleventh for public configuration if
// privileges on the optional materialization tables change after discovery.
pub(in crate::reads) const LIMIT: CollectionBudget = CollectionBudget {
    max_snapshot_rows: MAX_TIMESCALE_JOB_OBSERVATIONS as u32,
    page_rows: 64,
    page_bytes: 512 * 1024,
    total_bytes: 4 * 1024 * 1024,
    max_pages: 16,
    max_queries: 11,
    ..TELEMETRY
};

/// Every login has it until somebody takes it away.
pub(in crate::reads) const RIGHTS: &[DeclaredRight] = &[DeclaredRight::everywhere(
    "SELECT ON timescaledb_information.jobs + job_stats + job_history + job_errors + continuous_aggregates",
)];

pub async fn capture_with_objectives<R: QueryRead>(
    reader: &mut R,
    host: &str,
    port: u16,
    budget: &CollectionBudget,
    freshness: &crate::reads::freshness::FreshnessObjectives,
    profile: Option<&dyn ReadBinding>,
    approved: Option<Releases>,
) -> Result<JobRead> {
    budget.validate()?;
    if let Some(profile) = profile {
        profile.ensure_active()?;
    }
    let before = metadata::activity(reader, host, port).await?;
    check_release(approved, before.version)?;
    let owner = local_context::Context::observe(reader, &before).await?;
    if let Some(profile) = profile {
        let owner = owner.as_ref().ok_or_else(|| CollectionStop::SourceChanged.error())?;
        profile.bind_native(&owner.read_context()?, reader.connection_generation())?;
    }
    let database_oid = before.database_oid_string();
    let (catalog, materialization_catalog) = discovery::read(reader, &database_oid, &before.at).await?;
    let mut observations = Vec::new();
    let mut sources = Vec::new();
    let places = Places::within(budget.max_snapshot_rows);
    let states = read_states(reader, &catalog, places.states, &mut observations).await?;
    let metadata = catalog.metadata(None);
    let shows = |row: &JobRow| match row.scheduler_point() {
        Some((_, _, TimescaleJobPoint::State(state))) => metadata.shows_runs_of(state),
        _ => true,
    };
    let shown = match observations.iter().filter(|row| shows(row)).count() {
        all if states.complete_scope && all == observations.len() => Shown::All,
        0 if states.complete_scope => Shown::None,
        _ => Shown::Some,
    };
    sources.push(states);
    sources.push(read_runs(reader, &catalog, shown, places.runs, &mut observations).await?);
    sources.push(
        continuous_aggregates::read(
            reader,
            &catalog,
            places.aggregates,
            &mut observations,
            continuous_aggregates::MaterializationRead {
                available: materialization_catalog.is_some() && budget.max_queries >= LIMIT.max_queries,
                objectives: freshness,
                server_started_at: &before.started_at,
            },
        )
        .await?,
    );
    let completion = local_context::complete(reader, host, port, &before, owner.as_ref()).await?;
    let (final_catalog, final_materialization_catalog) = discovery::read(reader, &database_oid, &before.at).await?;
    if catalog != final_catalog {
        return Err(CollectionStop::SourceChanged.error());
    }
    if materialization_catalog != final_materialization_catalog {
        for observation in &mut observations {
            observation.forget_materialization()?;
        }
    }
    let context = completion.context;
    if let Some(profile) = profile {
        profile.verify_final(&context, reader.connection_generation())?;
    }
    let snapshot = evidence::TimescaleJobsSnapshot {
        metadata: catalog.metadata(context.database_writable),
        context,
        sources,
        observations,
    };
    if !snapshot.is_valid() {
        return Err(invalid());
    }
    Ok(snapshot)
}

/// How many rows each list may have, so that a long one never takes the places of the others.
struct Places {
    states: u32,
    runs: u32,
    aggregates: u32,
}

impl Places {
    fn within(rows: u32) -> Self {
        let share = |most: u32| {
            let share = u64::from(rows) * u64::from(most) / MAX_TIMESCALE_JOB_OBSERVATIONS as u64;
            most.min(share as u32)
        };
        let (runs, aggregates) = (share(MAX_JOB_RUN_ROWS), share(MAX_TIMESCALE_CONTINUOUS_AGGREGATE_ROWS));
        Self { states: MAX_JOB_STATE_ROWS.min(rows - runs - aggregates), runs, aggregates }
    }
}

/// Keeps the first rows of a list, and says of how many if the server has more.
fn first_rows(rows: &mut Vec<impl NativeRow>, limit: u32) -> Option<SourcePart> {
    if rows.len() <= limit as usize {
        return None;
    }
    let of = rows[0].value(jobs::ALL_ROWS).flatten().and_then(|count| count.parse().ok());
    rows.truncate(limit as usize);
    Some(SourcePart::FirstRows { of })
}

async fn read_states<R: QueryRead>(
    reader: &mut R,
    catalog: &Discovery,
    limit: u32,
    output: &mut Vec<JobRow>,
) -> Result<StateSourceCoverage> {
    let Some(view) = catalog.available(TimescaleJobViewKind::Jobs) else {
        return Ok(catalog.unavailable(TIMESCALE_JOBS_SOURCE, TimescaleJobViewKind::Jobs));
    };
    if limit == 0 {
        return Ok(exhausted(TIMESCALE_JOBS_SOURCE));
    }
    let stats = catalog.available(TimescaleJobViewKind::Statistics);
    let mut rows = reader.query(&sql::states(view, stats, limit + 1), limit as usize + 1).await?;
    let part = first_rows(&mut rows, limit);
    let count = rows.len() as u32;
    for (position, row) in rows.iter().enumerate() {
        let point = decode::state(row, position as u32 + 1)?;
        output.push(JobRow::new(JobValue::State(Box::new(point)))?);
    }
    let mut coverage =
        StateSourceCoverage::observed(TIMESCALE_JOBS_SOURCE.into(), count, stats.is_some()).with_part(part);
    if stats.is_none() {
        coverage = coverage.with_failure(Some(catalog.failure(TimescaleJobViewKind::Statistics)));
    }
    Ok(coverage)
}
/// Of which jobs the server shows this login the runs. It leaves out the others without an error.
#[derive(Clone, Copy, PartialEq)]
enum Shown {
    All,
    Some,
    None,
}

async fn read_runs<R: QueryRead>(
    reader: &mut R,
    catalog: &Discovery,
    shown: Shown,
    limit: u32,
    output: &mut Vec<JobRow>,
) -> Result<StateSourceCoverage> {
    let Some(view) = catalog.run_view() else {
        let kind = if catalog
            .view(TimescaleJobViewKind::History)
            .is_some_and(|view| view.state == TimescaleJobViewState::PermissionDenied)
        {
            TimescaleJobViewKind::History
        } else {
            TimescaleJobViewKind::Errors
        };
        return Ok(catalog.unavailable(TIMESCALE_JOB_RUNS_SOURCE, kind));
    };
    if limit == 0 {
        return Ok(exhausted(TIMESCALE_JOB_RUNS_SOURCE));
    }
    let hidden = HiddenRows::of(JOB_RUNS.needs, &[], |_| if shown == Shown::All { Held::Yes } else { Held::No });
    if shown == Shown::None {
        // The server would look through the whole history and show nothing of it.
        return Ok(StateSourceCoverage::observed(TIMESCALE_JOB_RUNS_SOURCE.into(), 0, true).without_hidden(hidden));
    }
    let mut rows = reader.query(&sql::runs(view, &catalog.window, limit + 1)?, limit as usize + 1).await?;
    let part = first_rows(&mut rows, limit);
    let count = rows.len() as u32;
    for (position, row) in rows.iter().enumerate() {
        let point = decode::run(row, position as u32 + 1, catalog.procedure_origin())?;
        output.push(JobRow::new(JobValue::Run(Box::new(point)))?);
    }
    Ok(StateSourceCoverage::observed(TIMESCALE_JOB_RUNS_SOURCE.into(), count, true)
        .with_part(part)
        .without_hidden(hidden))
}
fn exhausted(source: &str) -> StateSourceCoverage {
    StateSourceCoverage::unavailable(
        source.into(),
        CollectionStop::RowLimit.error().code,
        Some(CollectionStop::RowLimit),
    )
}
#[cfg(test)]
pub mod test_support;
#[cfg(test)]
async fn capture<R: QueryRead>(reader: &mut R, host: &str, port: u16, budget: &CollectionBudget) -> Result<JobRead> {
    capture_with_objectives(reader, host, port, budget, &Default::default(), None, None).await
}

#[cfg(test)]
mod tests;
