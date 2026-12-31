//! Supported retained OOM snapshots. This DMV is unsupported on boxed SQL Server even when its object exists.
//! Native row positions belong to this capture, not to a persistent event feed. Event time has no established
//! offset; native causes are heuristic and the diagnostic factor identifies no responsible query.
//! https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-os-out-of-memory-events
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::{
    capture_recipes::{CaptureLimit, limits},
    dataset::DatabaseAnalysis,
    memory_failures::{
        Availability, MAX_MEMORY_FAILURE_OBSERVATIONS, MssqlOutOfMemoryObservation, NATIVE_ROWS, PLATFORM_SQL,
        event_time, event_times_sql, history_between_sql, history_sql, qualify_read_error,
    },
    platform::{ENGINE_EDITION_AZURE_SQL_DATABASE, ENGINE_EDITION_MANAGED_INSTANCE},
    reads::{
        Asked, Cost, DatasetRead, DeclaredRecipe, Found, OnStandby, PointRead, Process, Proof, ReadId, ReadRow, Recipe,
        Repeats, Saved, Shared, Texts, WithoutRights,
    },
    rights,
    row::{NativeRow, integer, invalid_data},
    safety::{Admission, DeclaredSql, Owner},
    session::{ReadError, SqlServerSession},
    sql_parameter::SqlParameter,
};
use culprit_model::{
    Error, ErrorCode, MeasurementScope, Result, SharedResourceKind, coverage::UnreadLog, derived_diagnosis::EvidenceUse,
};
use culprit_protocol::{CollectionStop, RecipePurpose, recipes::RecipeSubject, saved_scan::ScanUse};

impl ReadRow for MssqlOutOfMemoryObservation {
    const TEXTS: Texts<Self> = Texts::None;
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Server;
    fn key(&self) -> Result<String> {
        self.key()
    }
    fn is_valid(&self) -> bool {
        self.is_valid()
    }
}

/// What a server or an elastic pool kept about the times when it ran out of memory.
///
/// It has never run on a real server: only Azure SQL Database and Managed Instance support the view, and no test has one of
/// those. The live jobs only let a SQL Server read the text of its statements.
pub struct MemoryFailures;

impl DeclaredRecipe for MemoryFailures {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.memory-failures"),
        version: 5,
        purpose: RecipePurpose::Baseline,
        subjects: &[
            RecipeSubject::Shared(SharedResourceKind::Instance),
            RecipeSubject::Shared(SharedResourceKind::Pool),
        ],
        editions: &[ENGINE_EDITION_AZURE_SQL_DATABASE, ENGINE_EDITION_MANAGED_INSTANCE],
        rights: rights::MEMORY_FAILURES,
        without_rights: WithoutRights::Refused,
        parts: &[],
        limit: CaptureLimit::Source(limits::memory_failure),
        cost: Cost::Unmeasured("only Azure SQL Database answers it"),
        repeats: Repeats::EverySeconds(300),
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: true,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::Instance, Owner::Pool]),
            statements: |_, _| {
                Ok(vec![PLATFORM_SQL.to_owned(), history_sql(), event_times_sql(), history_between_sql()])
            },
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        vec![vec![(&[super::NATIVE_OBJECT], vec![fixture::row()])], fixture::too_many()]
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({
            "oom_cause_desc": "QUERY_MEMORY_GRANTS",
            "committed_memory_mb": 950,
            "committed_memory_target_mb": 900,
        })
    }
}

impl DatasetRead for MemoryFailures {
    type Row = MssqlOutOfMemoryObservation;
    const SAVED: Saved = Saved {
        source: crate::read_sources::resources::MEMORY_FAILURES.id,
        capture: "shared-memory-failure-state",
        process: Process::IfKnown,
    };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::Incidents);
}

#[async_trait::async_trait]
impl PointRead for MemoryFailures {
    const PROOF: Proof = Proof::Server;
    async fn rows<S: SqlServerSession>(
        io: &mut S,
        asked: &Asked<'_>,
    ) -> Result<Option<Found<MssqlOutOfMemoryObservation>>> {
        // Only Azure SQL Database has elastic pools, so the edition is known.
        if !asked.is_a_pool() && !keeps_events(io).await? {
            return Ok(None);
        }
        Ok(Some(events(io, asked.limit()).await?.into()))
    }
}

/// Whether this product keeps them. SQL Server has the view and no support for it, so nothing else is tried there.
async fn keeps_events(reader: &mut impl SqlServerSession) -> Result<bool> {
    let platform = reader.query(PLATFORM_SQL, vec![], 1).await.map_err(ReadError::into_error)?;
    let [platform] = platform.as_slice() else { return Err(invalid_data()) };
    match Availability::from_edition(integer(platform, "edition")?) {
        Availability::ManagedInstance | Availability::AzureDatabase => Ok(true),
        Availability::Boxed => Ok(false),
        Availability::Unsupported => {
            Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")))
        }
    }
}

/// What the server kept, and how far back the read has all of it if that was too much for one read.
#[derive(Debug)]
pub struct KeptEvents {
    pub events: Vec<MssqlOutOfMemoryObservation>,
    pub unread: Option<UnreadLog>,
}

impl From<KeptEvents> for Found<MssqlOutOfMemoryObservation> {
    fn from(KeptEvents { events, unread }: KeptEvents) -> Self {
        Self { unread_log: unread, ..events.into() }
    }
}

/// None is a known unsupported boxed SQL Server product. Other failures retain their native error; no fallback.
pub async fn read(reader: &mut impl SqlServerSession, limit: usize) -> Result<Option<KeptEvents>> {
    if limit == 0 {
        return Err(CollectionStop::RowLimit.error());
    }
    if keeps_events(reader).await? { events(reader, limit).await.map(Some) } else { Ok(None) }
}

/// The newest events. A server that has more of them than fit is short of memory, and a sort would ask it for some. So
/// it only names their times, and Culprit finds the newest ones among those.
async fn events(reader: &mut impl SqlServerSession, limit: usize) -> Result<KeptEvents> {
    let limit = limit.min(NATIVE_ROWS);
    let rows = ask(reader, history_sql(), limit + 1, []).await?;
    if rows.len() <= limit {
        return Ok(KeptEvents { events: decoded(&rows)?, unread: None });
    }
    let times = ask(reader, event_times_sql(), MAX_MEMORY_FAILURE_OBSERVATIONS + 1, []).await?;
    if times.len() > MAX_MEMORY_FAILURE_OBSERVATIONS {
        return Err(CollectionStop::RowLimit.error());
    }
    let mut times = times.iter().map(event_time).collect::<Result<Vec<_>>>()?;
    times.sort_unstable_by(|one, other| other.cmp(one));
    // It started again in between, and its list is empty.
    let Some(newest) = times.first().cloned() else { return Ok(KeptEvents { events: Vec::new(), unread: None }) };
    let since = oldest_that_fits(&times, limit);
    // Newer ones than these are for the next read.
    let rows = ask(reader, history_between_sql(), limit, [since.to_owned(), newest]).await?;
    let is_cut = times.len() > limit;
    let unread = is_cut.then(|| UnreadLog::BeforeOnTheServersClock { time: since.to_owned() });
    Ok(KeptEvents { events: decoded(&rows)?, unread })
}

/// The time since when all events fit. `newest_first` has at least one. Of too many at the very same time some are left
/// out, and none of them is newer than the others.
fn oldest_that_fits(newest_first: &[String], limit: usize) -> &str {
    let fitting = &newest_first[..limit.min(newest_first.len())];
    let left_out = newest_first.get(limit);
    let whole = fitting.iter().rev().find(|time| Some(*time) != left_out);
    whole.unwrap_or(&newest_first[0])
}

async fn ask<const TIMES: usize>(
    reader: &mut impl SqlServerSession,
    sql: String,
    rows: usize,
    between: [String; TIMES],
) -> Result<Vec<NativeRow>> {
    let between = between.map(SqlParameter::Text);
    let parameters = [SqlParameter::Integer(rows as i64)].into_iter().chain(between).collect();
    reader.query(&sql, parameters, rows).await.map_err(|error| qualify_read_error(error.into_error()))
}

fn decoded(rows: &[NativeRow]) -> Result<Vec<MssqlOutOfMemoryObservation>> {
    rows.iter().enumerate().map(|(position, row)| MssqlOutOfMemoryObservation::decode(row, position)).collect()
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
#[cfg(test)]
mod tests;
