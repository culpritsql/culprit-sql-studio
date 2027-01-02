//! One held PostgreSQL session brackets the unfiltered client population with metadata and member probes.
mod blockers;

pub(super) use blockers::MAX_BLOCKERS;
pub use blockers::Polled;

use super::{
    asked_server,
    declaration::{DeclaredRecipe, Fills, OwnRead, TELEMETRY, check_release},
    native::{
        local_context::{self, Context},
        metadata,
    },
};
use crate::{
    backend_activity::{DATED_LOCK_WAITS, poll_blockers_sql, poll_sql},
    family::{
        activity_point::{BackendPoint, acquire},
        declared::Recipe,
        rights::ALL_STATS,
        statement_texts,
    },
    own_scans::DatabaseAnalysis,
    prepared_transactions,
    transaction_metadata::native_wait_class,
};
#[cfg(any(test, feature = "native-test-support"))]
use crate::{family::scripted::Answers, fixtures::sessions};
use culprit_model::{
    ActivityScopeBasis, Error, ErrorCode, MeasurementScope, Result, SourceFailure, StateSourceCoverage, UtcInstant,
    coverage::{SourcePart, WhyPartial},
    derived_diagnosis::EvidenceUse,
    releases::Releases,
    t,
};
use culprit_protocol::text_query::{QueryRead, ReadBinding};
use culprit_protocol::{
    CollectionBudget, CollectionStop, RecipePurpose,
    activity::{ActivityBlockingStatus, ActivityFrame, ActivityPopulation, ActivitySnapshotDescription, MOST_SESSIONS},
    declared_reads::{Approval, OnStandby, ReadId, Repeats},
    recipes::RecipeSubject,
    saved_scan::ScanUse,
};

pub const SOURCE: &str = "pg_stat_activity";
/// The `backend_type` of the sessions that a poll counts.
const POPULATION: &str = "client backend";

/// The session's own setup, two database and member bounds, one activity frame, and one question for the blockers or for
/// the SQL of new statements. One more names the prepared transactions, and only if one of them blocks somebody.
/// Orders and counts take 1 to 3 ms more with 680 sessions. If somebody waits for a lock, the poll also goes once through
/// the server's locks: 11 to 13 ms with 5 waiting sessions and 40,000 locks, and never more than the family's limit.
const LIMIT: CollectionBudget =
    CollectionBudget { max_snapshot_rows: MOST_SESSIONS, page_rows: MOST_SESSIONS, max_queries: 8, ..TELEMETRY };

/// The poll of the sessions.
pub struct Activity;

impl DeclaredRecipe for Activity {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("postgres.activity"),
        version: 10,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        repeats: Repeats::AsForEveryEngine,
        approval: Approval::Measured(Releases::Every),
        on_standby: OnStandby::Answers,
        sources: &[SOURCE],
        limit: LIMIT,
        rights: ALL_STATS,
    };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::Incidents);
    #[cfg(any(test, feature = "native-test-support"))]
    fn recorded(version: u32, _: bool) -> Answers {
        sessions::poll(version)
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "wait": { "native_type": "Lock: virtualxid", "owners": [{ "id": "43" }], "resources": null } })
    }
}

impl OwnRead for Activity {
    const FILLS: Fills = Fills::Activity;
    fn statements(limit: &CollectionBudget, version: &u32) -> Result<Vec<String>> {
        let mut statements = asked_server::context(*version)?;
        statements.extend([
            poll_sql(*version, limit.max_snapshot_rows as usize + 1),
            poll_blockers_sql(*version, MAX_BLOCKERS),
            prepared_transactions::holders_sql(),
        ]);
        if statement_texts::sessions_name_statements(*version) {
            statements.push(statement_texts::sql());
        }
        Ok(statements)
    }
}

/// Polls the sessions and checks at the end that it was the same server all the time. `Polled::with_last_question` comes
/// after it: if that question takes too long, it costs the connection, and the poll no longer needs one.
pub async fn capture<R: QueryRead>(
    reader: &mut R,
    host: &str,
    port: u16,
    budget: &CollectionBudget,
    profile: Option<&dyn ReadBinding>,
    approved: Option<Releases>,
) -> Result<Polled> {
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
    let sql = poll_sql(before.version, limit + 1);
    let database_oid = before.database_oid_string();
    let read =
        acquire(&database_oid, culprit_postgres_portable::PROFILE.grammar(), limit, |cap| reader.query(&sql, cap))
            .await?;
    if read.records.iter().any(|(row, _)| {
        row.text("backend_type").as_deref() != Some(POPULATION)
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
    let observations: Vec<_> = read.records.into_iter().filter_map(|(_, point)| point).map(as_polled).collect();
    let dates_waits = before.version >= DATED_LOCK_WAITS && read.unread_lock_waits.is_none();
    let part = if read.limited {
        Some(SourcePart::FirstRows { of: None })
    } else if !qualified {
        Some(SourcePart::Because(WhyPartial::UnknownServer))
    } else {
        // A login that lacks the right reads that instead.
        (completion.full_visibility && !visible).then_some(SourcePart::Because(WhyPartial::LeftOut))
    };
    let mut coverage = StateSourceCoverage::collected(SOURCE.into(), observations.len() as u32)
        .with_part(part)
        .with_unread_lock_waits(read.unread_lock_waits)
        .with_unfit_rows(read.unfit)
        .with_server_start(UtcInstant::parse(&before.started_at).ok());
    if !completion.full_visibility {
        coverage = coverage.with_failure(Some(SourceFailure::missing(ALL_STATS)));
    }
    if !read.limited && (!visible || !qualified) {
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
        counted: read.counted,
        observations: observations.len() as u32,
        coverage,
    };
    Ok(Polled {
        frame: ActivityFrame { context, snapshot, rows: observations },
        version: before.version,
        database_oid,
        limit,
        dates_waits,
    })
}

/// A row of a poll says who waits, and nothing about whom the session waits for.
fn as_polled(mut row: BackendPoint) -> BackendPoint {
    row.blocking_status = ActivityBlockingStatus::Unknown;
    if let Some(wait) = &mut row.wait {
        wait.class = native_wait_class(wait.native_type.as_deref()).or(wait.class);
    }
    row
}

/// Whether a poll counts this session. A blocker can also be in another database, or no client at all.
fn is_counted(row: &BackendPoint) -> bool {
    row.scope == ActivityScopeBasis::SessionDatabase && row.session_context.backend_type.as_deref() == Some(POPULATION)
}

#[cfg(test)]
mod tests;
