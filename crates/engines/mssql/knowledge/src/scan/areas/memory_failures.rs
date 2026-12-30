//! Explicit scan policy over the same retained native reader used by background collection.
//! Native rows remain provisional until their physical route/resource and owned shutdown are confirmed.
use crate::memory_failures::MemoryFailureSnapshot;
use crate::memory_failures::reads::{self as oom_events, KeptEvents};
use crate::memory_failures::{Availability, NATIVE_ROWS};
use crate::resources::reads::history::pool;
use crate::row::invalid_data;
use crate::session::SqlServerSession;
use crate::{instance, sources};
use culprit_model::{
    Coverage, ErrorCode, MeasurementScope, Result, SharedResourceIdentity, SharedResourceKind, coverage::UnreadLog,
};
use culprit_protocol::{CollectionBudget, CollectionStop};

/// Two reads of the context of a managed instance, the platform, and three for the events of a list that is too long.
pub const MAX_QUERIES: u32 = 8;

#[derive(PartialEq, Eq)]
enum Context {
    ManagedInstance(instance::Context),
    Azure(pool::Membership),
}
impl Context {
    async fn read<R: SqlServerSession>(reader: &mut R, edition: i64) -> Result<(Self, String)> {
        match Availability::from_edition(edition) {
            Availability::ManagedInstance => {
                instance::read(reader).await.map(|(context, at)| (Self::ManagedInstance(context), at))
            }
            Availability::AzureDatabase => pool::identity(reader).await.map(|(context, at)| (Self::Azure(context), at)),
            _ => Err(invalid_data()),
        }
    }
    fn resource(&self) -> Option<SharedResourceIdentity> {
        match self {
            Self::ManagedInstance(context) => Some(context.identity.clone()),
            Self::Azure(context) => context.pool.as_ref().map(|pool| pool.identity.clone()),
        }
    }
}

pub fn bounded_budget(requested: &CollectionBudget, envelope_queries: u32) -> CollectionBudget {
    CollectionBudget {
        max_queries: requested.max_queries.min(MAX_QUERIES.saturating_add(envelope_queries)),
        max_snapshot_rows: requested.max_snapshot_rows.min(NATIVE_ROWS as u32),
        page_rows: requested.page_rows.min(NATIVE_ROWS as u32),
        page_bytes: requested.page_bytes.min(8 * 1024 * 1024),
        total_bytes: requested.total_bytes.min(64 * 1024 * 1024),
        statement_timeout_ms: requested.statement_timeout_ms.min(3_000),
        total_timeout_ms: requested.total_timeout_ms.min(10_000),
        ..requested.clone()
    }
}

pub fn budget() -> CollectionBudget {
    bounded_budget(&crate::scan::application_budget(), 0)
}

pub async fn collect(
    sessions: &impl crate::scan::ScanSessions,
    requested: bool,
    edition: i64,
) -> (Option<MemoryFailureSnapshot>, Coverage) {
    let mut reader = sessions.open(budget());
    collect_from(&mut reader, requested, edition).await
}

async fn staged<R: SqlServerSession>(
    reader: &mut R,
    edition: i64,
) -> Result<Option<(MemoryFailureSnapshot, Option<UnreadLog>)>> {
    let (context, observed_from) = Context::read(reader, edition).await?;
    let Some(KeptEvents { events, unread }) = oom_events::read(reader, NATIVE_ROWS).await? else { return Ok(None) };
    let (after, observed_until) = Context::read(reader, edition).await?;
    if after != context {
        return Err(CollectionStop::SourceChanged.error());
    }
    let resource = context.resource();
    let snapshot = MemoryFailureSnapshot {
        source: sources::MEMORY_FAILURES.name.into(),
        observed_from,
        observed_until,
        scope: if resource.as_ref().is_some_and(|resource| resource.kind == SharedResourceKind::Pool) {
            MeasurementScope::Pool
        } else {
            MeasurementScope::Server
        },
        resource,
        observations: events,
    };
    if !snapshot.is_valid() {
        return Err(invalid_data());
    }
    Ok(Some((snapshot, unread)))
}

pub async fn collect_from<R: SqlServerSession>(
    reader: &mut R,
    requested: bool,
    edition: i64,
) -> (Option<MemoryFailureSnapshot>, Coverage) {
    let mut coverage = Coverage::default();
    if !requested {
        coverage.not_applicable(
            &sources::MEMORY_FAILURES,
            culprit_model::message!("provider.memory_failures.not_requested"),
        );
        return (None, coverage);
    }
    if Availability::from_edition(edition) == Availability::Boxed {
        coverage.not_applicable(
            &sources::MEMORY_FAILURES,
            culprit_model::message!("provider.mssql.memory_failures.boxed_unavailable"),
        );
        return (None, coverage);
    }
    if Availability::from_edition(edition) == Availability::Unsupported {
        coverage.source_failed(
            &sources::MEMORY_FAILURES,
            &culprit_model::Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")),
        );
        return (None, coverage);
    }
    let result = staged(reader, edition).await;
    let result = crate::session::finish(reader, result).await;
    match result {
        Ok(Some((snapshot, unread))) => {
            match unread {
                Some(unread) => {
                    coverage.partial(&sources::MEMORY_FAILURES, unread.message(sources::MEMORY_FAILURES.name));
                }
                None => coverage.completed(&sources::MEMORY_FAILURES, snapshot.observations.len()),
            }
            (Some(snapshot), coverage)
        }
        Ok(None) => {
            coverage.not_applicable(
                &sources::MEMORY_FAILURES,
                culprit_model::message!("provider.mssql.memory_failures.boxed_unavailable"),
            );
            (None, coverage)
        }
        Err(error) => {
            coverage.source_failed(&sources::MEMORY_FAILURES, &error);
            if let Some(hint) = error.hint_source() {
                coverage.note(sources::MEMORY_FAILURES.name, hint);
            }
            (None, coverage)
        }
    }
}

#[cfg(test)]
mod tests;
