//! Build the interactive census while retaining any qualified native action context.
use crate::activity::live::{LiveParticipant, LiveReading};
use crate::session::SqlServerSession;
use culprit_model::{DatabaseIdentity, Result};
use culprit_protocol::activity::ActivityFrame;
const LIVE_ACTIVITY_ROWS: u32 = 10_000;
const LIVE_ACTIVITY_PAGE_BYTES: u32 = 8 * 1024 * 1024;
const LIVE_STATEMENT_TIMEOUT_MS: u32 = 10_000;
const LIVE_ACTION_QUERIES: u32 = 9;

pub fn options(qualify_actions: bool) -> super::ReadOptions {
    use super::{IdentityDetail, ReadOptions};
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
    ReadOptions { budget, identity: IdentityDetail::Endpoint }
}
pub async fn read<R: SqlServerSession>(
    reader: &mut super::ActivityReader<R>,
    qualify_actions: bool,
) -> Result<(LiveReading, DatabaseIdentity)> {
    use culprit_protocol::activity::ActivityDetailStatus;
    let authority = if qualify_actions {
        super::capture::ActivityAuthorityPolicy::AdministrativeCandidates
    } else {
        super::capture::ActivityAuthorityPolicy::MetadataOnly
    };
    let mut pending = super::capture::PendingActivityFrame::begin(reader, authority).await?;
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
    let database = completed
        .context
        .target
        .database()
        .cloned()
        .ok_or_else(|| culprit_protocol::CollectionStop::SourceChanged.error())?;
    let rows = frame
        .records
        .into_iter()
        .map(|record| {
            let statement = if record.facts.key.request.is_some() { &record.current_sql } else { &record.previous_sql };
            let sql = statement.text().map(str::trim).filter(|sql| !sql.is_empty()).map(String::from);
            LiveParticipant { point: record.into_redacted_point(), sql }
        })
        .collect();
    let live = LiveReading {
        census: ActivityFrame { context: completed.context, snapshot: completed.snapshot, rows },
        action_context: context,
        notes,
    };
    Ok((live, database))
}
