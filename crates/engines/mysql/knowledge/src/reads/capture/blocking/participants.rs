//! Selected native request/session points through Activity's one projection and decoder.
use super::*;
use culprit_model::time::canonical_time;
use culprit_protocol::activity::ActivityIndex;
#[derive(Clone)]
pub(super) struct Frame {
    pub rows: Vec<MysqlActivityPoint>,
    pub at: String,
    pub limited: bool,
}
pub(super) async fn root<R: QueryRead>(
    reader: &mut R,
    meta: &Metadata,
    focus: RequestOrigin<'_>,
    max_sql: usize,
    grammar: &culprit_model::GrammarProfile,
) -> Result<Frame> {
    let id = session_id(&focus.actor.session.id)?;
    let sql = native::activity::selected_request_query(native::activity::payload::COLUMNS, 2);
    let raw = reader
        .read(
            &sql,
            vec![Value::UInt(max_sql as u64), Value::UInt(id), Value::from(meta.connection.database_name.clone())],
            2,
        )
        .await?;
    decode(&raw, meta, (max_sql, grammar), 1, &canonical_time(&meta.connection.at)?)
}
/// Every selected session with its open transaction and with what it runs, or ran last if it's idle. If all of them are
/// gone by now, the answer has no time of its own and takes the one of the look before.
pub(super) async fn selected<R: QueryRead>(
    reader: &mut R,
    meta: &Metadata,
    ids: &[u64],
    before: &str,
    max_sql: usize,
    grammar: &culprit_model::GrammarProfile,
) -> Result<Frame> {
    let columns = native::activity::payload::participant_columns();
    let sql = native::activity::selected_participants_query(&columns, ids.len(), ids.len() + 1)?;
    let mut parameters = vec![Value::UInt(max_sql as u64); 2];
    parameters.extend(ids.iter().copied().map(Value::UInt));
    let raw = reader.read(&sql, parameters, ids.len() + 1).await?;
    for row in &raw {
        if !ids.contains(&native::integer(row, "id")?)
            || row.native_text("thread_type")?.as_deref() != Some("FOREGROUND")
        {
            return Err(CollectionStop::SourceChanged.error());
        }
    }
    let mut frame = decode(&raw, meta, (max_sql, grammar), ids.len(), before)?;
    // Only this query selects the last statement of an idle session. The first look at the one that waited does not.
    for (actor, row) in frame.rows.iter_mut().zip(&raw).filter(|(actor, _)| actor.idle) {
        actor.previous = Some(native::activity::payload::decode_previous(row, max_sql, grammar)?);
        if !actor.is_valid() {
            return Err(native::invalid());
        }
    }
    Ok(frame)
}

/// Together the texts of all participants stay within the answer, not only each of them.
pub(super) fn statement_bytes(budget: &CollectionBudget, participants: usize) -> usize {
    (budget.max_sql_bytes as usize).min(budget.total_bytes as usize / (8 * participants.max(1)))
}

fn decode(
    raw: &[Rec],
    meta: &Metadata,
    (max_sql, grammar): (usize, &culprit_model::GrammarProfile),
    limit: usize,
    before: &str,
) -> Result<Frame> {
    if raw.len() > limit + 1 {
        return Err(native::invalid());
    }
    let limited = raw.len() > limit;
    let mut at = None;
    let mut rows = Vec::new();
    for row in raw.iter().take(limit) {
        let stamp = canonical_time(&native::text(row, "observed_at")?)?;
        if at.as_ref().is_some_and(|at| at != &stamp) {
            return Err(native::invalid());
        }
        at = Some(stamp);
        let mut actor = native::activity::decode(row, &meta.connection.database_name, true)?
            .ok_or_else(|| CollectionStop::SourceUnavailable.error())?;
        if actor.key.request.is_some() {
            let (payload, raw_sql) = native::activity::payload::decode(row, max_sql, grammar)?;
            actor.statement = payload;
            actor.statement_maintenance =
                raw_sql.as_deref().map(|raw| culprit_model::StatementMaintenance::classify_for_grammar(raw, grammar));
        }
        if !actor.is_valid() {
            return Err(native::invalid());
        }
        rows.push(actor);
    }
    ActivityIndex::new(&rows)?;
    Ok(Frame { rows, at: at.unwrap_or_else(|| before.to_owned()), limited })
}
pub(super) fn same_request(row: &MysqlActivityPoint, focus: RequestOrigin<'_>) -> bool {
    row.key == *focus.actor && row.statement_identity.as_ref() == focus.statement_identity
}
pub(super) fn request_state(frame: &Frame, focus: RequestOrigin<'_>) -> BlockingRequestState {
    match frame.rows.iter().find(|row| row.key.session.id == focus.actor.session.id) {
        None => BlockingRequestState::Missing,
        Some(row) if same_request(row, focus) => BlockingRequestState::SameStatement,
        Some(_) => BlockingRequestState::Changed,
    }
}
