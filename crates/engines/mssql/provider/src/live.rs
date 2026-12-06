#[cfg(test)]
use culprit_core::{LiveState, SessionAction};
use culprit_model::{DatabaseIdentity, Error, ErrorCode, Result};
use culprit_mssql_knowledge::activity::live::{LiveParticipant, LiveReading};
use culprit_protocol::activity::ActivityFrame;

use crate::conn::Pool;
mod actions;
pub(crate) use actions::interrupt;
#[cfg(test)]
mod tests;

const LIVE_ACTIVITY_ROWS: u32 = 10_000;
const LIVE_ACTIVITY_PAGE_BYTES: u32 = 8 * 1024 * 1024;
const LIVE_STATEMENT_TIMEOUT_MS: u32 = 10_000;
const LIVE_ACTION_QUERIES: u32 = 9;

#[cfg(test)]
pub(crate) async fn collect(
    pool: std::sync::Arc<Pool>,
    host: String,
    port: u16,
    qualify_actions: bool,
) -> Result<LiveState> {
    culprit_core::facts::mssql::bind_live(collect_with_database(pool, host, port, qualify_actions).await?.0)
}

pub(crate) async fn collect_with_database(
    pool: std::sync::Arc<Pool>,
    host: String,
    port: u16,
    qualify_actions: bool,
) -> Result<(LiveReading, DatabaseIdentity)> {
    use crate::activity::{ActivityReader, IdentityDetail, ReadOptions};
    use culprit_protocol::CollectionBudget;
    let mut budget = CollectionBudget {
        max_snapshot_rows: LIVE_ACTIVITY_ROWS,
        page_bytes: LIVE_ACTIVITY_PAGE_BYTES,
        statement_timeout_ms: LIVE_STATEMENT_TIMEOUT_MS,
        ..CollectionBudget::default()
    };
    if qualify_actions {
        budget.max_queries = LIVE_ACTION_QUERIES;
    }
    let options = ReadOptions { budget, identity: IdentityDetail::Endpoint };
    let mut reader = ActivityReader::open(pool, options, host, port)?;
    collect_native_from(&mut reader, qualify_actions).await
}

#[cfg(test)]
pub(crate) async fn collect_from<R: crate::read::NativeRead>(
    reader: &mut crate::activity::ActivityReader<R>,
) -> Result<LiveState> {
    Ok(collect_qualified_from(reader, false).await?.0)
}

#[cfg(test)]
async fn collect_qualified_from<R: crate::read::NativeRead>(
    reader: &mut crate::activity::ActivityReader<R>,
    qualify_actions: bool,
) -> Result<(LiveState, DatabaseIdentity)> {
    let (read, database) = collect_native_from(reader, qualify_actions).await?;
    Ok((culprit_core::facts::mssql::bind_live(read)?, database))
}

async fn collect_native_from<R: crate::read::NativeRead>(
    reader: &mut crate::activity::ActivityReader<R>,
    qualify_actions: bool,
) -> Result<(LiveReading, DatabaseIdentity)> {
    use culprit_protocol::{CollectionStop, SourceShutdown};
    let result = read(reader, qualify_actions).await;
    if reader.close().await == SourceShutdown::Unconfirmed {
        return Err(CollectionStop::CancellationUnconfirmed.error());
    }
    result
}

async fn read<R: crate::read::NativeRead>(
    reader: &mut crate::activity::ActivityReader<R>,
    qualify_actions: bool,
) -> Result<(LiveReading, DatabaseIdentity)> {
    use culprit_protocol::activity::ActivityDetailStatus;
    let authority = if qualify_actions {
        crate::activity::capture::ActivityAuthorityPolicy::AdministrativeCandidates
    } else {
        crate::activity::capture::ActivityAuthorityPolicy::MetadataOnly
    };
    let mut pending = crate::activity::capture::PendingActivityFrame::begin(reader, authority).await?;
    pending.require_complete()?;
    let keys = pending.baseline.frame.sql_context_keys();
    let limit = reader.sql_limit();
    let details = reader.enrich(&mut pending.baseline.frame, &keys, true, limit).await?;
    let completed = pending.finish(reader).await?;
    let context = completed.action_context;
    let frame = completed.frame;
    let mut notes = if matches!(details, ActivityDetailStatus::Unavailable { .. }) {
        vec![culprit_model::t!("provider.mssql.activity.details_unavailable")]
    } else {
        Vec::new()
    };
    if qualify_actions && context.is_none() {
        notes.push(culprit_model::t!("model.session_action.unavailable"));
    }
    let read_context = completed.description.activity_read_context()?;
    let culprit_core::telemetry::SourceObservation::Activity { snapshot, .. } = completed.description.observation
    else {
        return Err(crate::read::invalid_data());
    };
    let database = frame.context.database;
    let rows = frame
        .records
        .into_iter()
        .map(|record| {
            let statement = if record.facts.key.request.is_some() { &record.current_sql } else { &record.previous_sql };
            let sql = statement.text().map(str::trim).filter(|sql| !sql.is_empty()).map(String::from);
            LiveParticipant { point: record.into_redacted_point(), sql }
        })
        .collect();
    let live =
        LiveReading { census: ActivityFrame { context: read_context, snapshot, rows }, action_context: context, notes };
    Ok((live, database))
}

/// Cancelling a statement, which SQL Server can only do by ending its session.
pub(crate) fn cancel_unsupported() -> Error {
    Error::new(ErrorCode::Unsupported, culprit_model::t!("provider.mssql.session.cancel_unsupported"))
        .with_hint(culprit_model::t!("provider.mssql.session.cancel_unsupported.hint"))
}

pub(crate) fn session_gone(id: u64) -> Error {
    Error::not_found(culprit_model::t!("provider.mssql.session.gone", id = id.to_string()))
}

pub(crate) fn own_session(id: u64) -> Error {
    Error::invalid(culprit_model::t!("provider.mssql.session.own", id = id.to_string()))
}

pub(crate) fn system_session(id: u64) -> Error {
    Error::invalid(culprit_model::t!("provider.mssql.session.system", id = id.to_string()))
}
