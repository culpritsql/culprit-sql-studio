//! Build the interactive census while retaining any qualified native action context.
use super::NativeStatement;
use crate::activity::live::{LiveParticipant, LiveReading};
use crate::session::SqlServerSession;
use culprit_model::{DatabaseIdentity, Result, i18n::ReportText, message, plan::PayloadUnavailable};
use culprit_protocol::activity::ActivityFrame;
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
    let mut notes: Vec<ReportText> = if matches!(details, ActivityDetailStatus::Unavailable { .. }) {
        vec![message!("provider.mssql.activity.details_unavailable").into()]
    } else {
        Vec::new()
    };
    if qualify_actions && context.is_none() {
        notes.push(message!("model.session_action.unavailable").into());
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
            let sql = match statement {
                // The text of a request without a current statement is its whole batch. The point has it as such.
                NativeStatement::Available(_) if record.facts.code.is_some() => Err(PayloadUnavailable::Missing),
                NativeStatement::Available(text) if text.trim().is_empty() => Err(PayloadUnavailable::Missing),
                NativeStatement::Available(text) => Ok(text.trim().to_owned()),
                NativeStatement::Unavailable(reason) => Err(*reason),
            };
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
