//! One installed-view acquisition for scans and retained job diagnostics. No job or policy is executed.
#[cfg(test)]
use super::Row;
use super::{QueryRead, invalid, local_context, metadata};
use crate::family::{declared::Recipe, session::refused_only_this_statement};
use crate::own_scans::DatabaseAnalysis;
use crate::reads::declaration::{DeclaredRecipe, Fills, OwnRead, TELEMETRY, check_release};
#[cfg(test)]
use crate::timescale::jobs::evidence::{
    SchedulerRow, TimescaleJobPoint, TimescaleJobProcedure, TimescaleJobProcedureOrigin, TimescaleJobState,
    TimescaleJobTimestamp, TimescaleJobViewCapability,
};
use crate::timescale::jobs::{
    self, JOB_RUNS,
    acquisition::{JobRead, JobRow, JobValue},
    evidence::{
        self, MAX_JOB_RUN_ROWS, MAX_JOB_STATE_ROWS, MAX_TIMESCALE_CONTINUOUS_AGGREGATE_ROWS,
        MAX_TIMESCALE_JOB_OBSERVATIONS, TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, TIMESCALE_JOB_RUNS_SOURCE,
        TIMESCALE_JOBS_SOURCE, TimescaleJobRunVisibility, TimescaleJobRunWindow, TimescaleJobViewKind,
        TimescaleJobViewState, TimescaleMaterializationObjective,
    },
};
#[cfg(any(test, feature = "native-test-support"))]
use crate::{family::scripted::Answers, fixtures::job_rows};
use culprit_model::{
    Error, Result, StateSourceCoverage,
    coverage::{HiddenRows, SourcePart},
    derived_diagnosis::EvidenceUse,
    error::{DeclaredRight, Held},
    releases::Releases,
};
use culprit_protocol::{
    CollectionBudget, CollectionStop, DatasetFields, NativeRow, RecipePurpose,
    activity::MissingReason,
    declared_reads::{Approval, OnStandby, ReadId, Repeats},
    list_parts::places_of_each,
    recipes::RecipeSubject,
    saved_scan::ScanUse,
    slow_source,
    text_query::ReadBinding,
};
use std::time::Duration;

#[cfg(test)]
use std::collections::BTreeMap;
mod continuous_aggregates;
use crate::timescale::jobs::evidence::decode;
mod discovery;
mod sql;
use discovery::Discovery;

// Ten native statements suffice normally. Reserve the eleventh for public configuration if
// privileges on the optional materialization tables change after discovery.
const LIMIT: CollectionBudget = CollectionBudget {
    max_snapshot_rows: MAX_TIMESCALE_JOB_OBSERVATIONS as u32,
    page_rows: 64,
    page_bytes: 512 * 1024,
    total_bytes: 4 * 1024 * 1024,
    max_pages: 16,
    max_queries: 11,
    ..TELEMETRY
};

/// Every login has it until somebody takes it away.
pub(crate) const RIGHTS: &[DeclaredRight] = &[DeclaredRight::everywhere(
    "SELECT ON timescaledb_information.jobs + job_stats + job_history + job_errors + continuous_aggregates",
)];

/// The jobs of TimescaleDB, their runs and the continuous aggregates that they refresh.
pub struct TimescaleJobs;

impl DeclaredRecipe for TimescaleJobs {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("postgres.timescale-jobs"),
        version: 6,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        // The standard period of five minutes finds a failed job soon, and the most that the read took is 0.3% of one core
        // then.
        repeats: Repeats::AsForEveryEngine,
        approval: Approval::Measured(Releases::Every),
        on_standby: OnStandby::Answers,
        sources: &[TIMESCALE_JOBS_SOURCE, TIMESCALE_JOB_RUNS_SOURCE, TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE],
        limit: LIMIT,
        rights: RIGHTS,
    };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::Report);
    #[cfg(any(test, feature = "native-test-support"))]
    fn recorded(_: u32, _: bool) -> Answers {
        job_rows::recorded()
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "procedure": { "name": "refresh_owned" } })
    }
}

impl OwnRead for TimescaleJobs {
    const FILLS: Fills = Fills::Dataset(DatasetFields::Jobs);
    fn statements(_: &CollectionBudget, version: &u32) -> Result<Vec<String>> {
        sql::statements(*version)
    }
}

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
    let connection = reader.connection_generation();
    let time_limit = Duration::from_millis(budget.statement_timeout_ms.into());
    // The history of a busy server takes much longer than the other two lists, and they say most without it.
    let gap = |source, now, error| gap_of(source, slow_source::is_same_session(connection, now), time_limit, error);
    let states = read_states(reader, &catalog, places.states, &mut observations).await;
    let (states, shown) = match states {
        Ok(read) => read,
        Err(error) => {
            let states = gap(TIMESCALE_JOBS_SOURCE, reader.connection_generation(), error)?;
            (states, Shown::without_the_jobs(&catalog))
        }
    };
    sources.push(states);
    let runs = read_runs(reader, &catalog, shown, places.runs, &mut observations).await;
    sources.push(runs.or_else(|error| gap(TIMESCALE_JOB_RUNS_SOURCE, reader.connection_generation(), error))?);
    let materialization = continuous_aggregates::MaterializationRead {
        available: materialization_catalog.is_some() && budget.max_queries >= LIMIT.max_queries,
        objectives: freshness,
        server_started_at: &before.started_at,
    };
    sources.push(if slow_source::is_too_slow(&sources) {
        slow_source::not_asked(TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE)
    } else {
        let aggregates =
            continuous_aggregates::read(reader, &catalog, places.aggregates, &mut observations, materialization).await;
        aggregates
            .or_else(|error| gap(TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, reader.connection_generation(), error))?
    });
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

/// A list whose statement ran out of time is missing alone. Any other error ends the whole read.
fn gap_of(source: &str, session_goes_on: bool, time_limit: Duration, error: Error) -> Result<StateSourceCoverage> {
    let reason = MissingReason::of(error.clone(), refused_only_this_statement);
    slow_source::gap(source, &reason, time_limit, session_goes_on).ok_or(error)
}

/// How many rows each list may have, so that a long one never takes the places of the others.
struct Places {
    states: u32,
    runs: u32,
    aggregates: u32,
}

impl Places {
    fn within(rows: u32) -> Self {
        let most = [MAX_JOB_STATE_ROWS, MAX_JOB_RUN_ROWS, MAX_TIMESCALE_CONTINUOUS_AGGREGATE_ROWS];
        let [states, runs, aggregates] = places_of_each(rows, most);
        Self { states, runs, aggregates }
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
) -> Result<(StateSourceCoverage, Shown)> {
    let without_jobs = Shown::without_the_jobs(catalog);
    let Some(view) = catalog.available(TimescaleJobViewKind::Jobs) else {
        return Ok((catalog.unavailable(TIMESCALE_JOBS_SOURCE, TimescaleJobViewKind::Jobs), without_jobs));
    };
    if limit == 0 {
        return Ok((exhausted(TIMESCALE_JOBS_SOURCE), without_jobs));
    }
    let stats = catalog.available(TimescaleJobViewKind::Statistics);
    let mut rows = reader.query(&sql::states(view, stats, limit + 1), limit as usize + 1).await?;
    let shown = if without_jobs == Shown::All { Shown::All } else { Shown::of(&rows)? };
    let part = first_rows(&mut rows, limit);
    let count = rows.len() as u32;
    for (position, row) in rows.iter().enumerate() {
        let point = decode::state(row, position as u32 + 1)?;
        output.push(JobRow::new(JobValue::State(Box::new(point)))?);
    }
    let mut coverage = StateSourceCoverage::collected(TIMESCALE_JOBS_SOURCE.into(), count).with_part(part);
    if stats.is_none() {
        coverage = coverage.with_failure(Some(catalog.failure(TimescaleJobViewKind::Statistics)));
    }
    Ok((coverage, shown))
}

/// Of which jobs the server shows this login the runs. It leaves out the others without an error.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Shown {
    All,
    Some,
    None,
    /// Nobody could read the list of the jobs.
    NotKnown,
}

impl Shown {
    /// Whoever owns the database sees all runs, also if nobody can read the list of the jobs.
    fn without_the_jobs(catalog: &Discovery) -> Self {
        let owns_the_database = catalog.metadata(None).run_visibility == TimescaleJobRunVisibility::DatabaseOwner;
        if owns_the_database { Self::All } else { Self::NotKnown }
    }

    /// Every row has the numbers of all jobs, so a list that stops at its limit doesn't look like a missing right.
    fn of(jobs: &[impl NativeRow]) -> Result<Self> {
        let Some(first) = jobs.first() else { return Ok(Self::All) };
        let number = |name| first.value(name).flatten().and_then(|count| count.parse::<u64>().ok()).ok_or_else(invalid);
        let (all, with_runs) = (number(jobs::ALL_ROWS)?, number(jobs::JOBS_WITH_RUNS)?);
        match with_runs {
            0 => Ok(Self::None),
            some if some < all => Ok(Self::Some),
            _ => Ok(Self::All),
        }
    }

    fn held(self) -> Held {
        match self {
            Self::All => Held::Yes,
            Self::Some | Self::None => Held::No,
            Self::NotKnown => Held::NotKnown,
        }
    }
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
    let hidden = HiddenRows::of(JOB_RUNS.needs, &[], |_| shown.held());
    if shown == Shown::None {
        // The server would look through the whole history and show nothing of it.
        return Ok(StateSourceCoverage::collected(TIMESCALE_JOB_RUNS_SOURCE.into(), 0).without_hidden(hidden));
    }
    let mut rows = reader.query(&sql::runs(view, &catalog.window, limit + 1)?, limit as usize + 1).await?;
    let part = first_rows(&mut rows, limit);
    let count = rows.len() as u32;
    for (position, row) in rows.iter().enumerate() {
        let point = decode::run(row, position as u32 + 1, catalog.procedure_origin())?;
        output.push(JobRow::new(JobValue::Run(Box::new(point)))?);
    }
    Ok(StateSourceCoverage::collected(TIMESCALE_JOB_RUNS_SOURCE.into(), count).with_part(part).without_hidden(hidden))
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
