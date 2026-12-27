//! Build the interactive census while retaining any qualified native action context.
use super::{NativeStatement, telemetry::participants::MAX_POLL_QUERIES};
use crate::activity::live::{LiveParticipant, LiveReading};
use crate::session::SqlServerSession;
use crate::statement_texts;
use culprit_model::{DatabaseIdentity, Result, i18n::ReportText, message, plan::PayloadUnavailable};
use culprit_protocol::activity::{ActivityFrame, AnswerPart, MissingPart, MissingReason};

/// What a view sends at most: everything that a poll sends, and then the SQL of the sessions.
pub const MAX_QUERIES: u32 = MAX_POLL_QUERIES + statement_texts::MOST_QUERIES;

pub async fn read<R: SqlServerSession>(
    reader: &mut super::ActivityReader<R>,
    qualify_actions: bool,
) -> Result<(LiveReading, DatabaseIdentity)> {
    let authority = if qualify_actions {
        super::capture::ActivityAuthorityPolicy::AdministrativeCandidates
    } else {
        super::capture::ActivityAuthorityPolicy::MetadataOnly
    };
    let mut pending = super::capture::PendingActivityFrame::begin(reader, authority).await?;
    pending.require_complete()?;
    // The sessions are there. The server is checked first. Their SQL and the queues for memory come last, because each of
    // them can cost only itself then.
    let (completed, is_late) = pending.finish_view(reader).await?;
    let context = completed.action_context;
    let mut frame = completed.frame;
    let keys = frame.sql_context_keys();
    let limit = reader.sql_limit();
    let reason = if is_late {
        // The session ended with that check, and another one doesn't have to be the same server.
        (!keys.is_empty()).then_some(MissingReason::NotInTime)
    } else {
        reader.enrich_last(&mut frame, &keys, limit).await?
    };
    let mut snapshot = completed.snapshot;
    // Nothing follows a question that ran out of time.
    let has_time = !is_late && reason != Some(MissingReason::NotInTime);
    snapshot.coverage.query_memory =
        reader.ask_memory_queues_last(&mut frame, completed.reservations, has_time).await?;
    let missing = reason.map(|reason| MissingPart { part: AnswerPart::Statements, reason }).into_iter().collect();
    let mut notes: Vec<ReportText> = Vec::new();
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
                NativeStatement::Available(_) if record.facts.code_without_a_statement().is_some() => {
                    Err(PayloadUnavailable::Missing)
                }
                NativeStatement::Available(text) if text.trim().is_empty() => Err(PayloadUnavailable::Missing),
                NativeStatement::Available(text) => Ok(text.trim().to_owned()),
                NativeStatement::Unavailable(reason) => Err(*reason),
            };
            LiveParticipant { point: record.into_redacted_point(), sql }
        })
        .collect();
    let live = LiveReading {
        census: ActivityFrame { context: completed.context, snapshot, rows },
        action_context: context,
        notes,
        missing,
    };
    Ok((live, database))
}
