//! Selected native request/session points through Activity's one projection and decoder.
use super::*;
use crate::{
    innodb_transactions::lists::InnodbLists,
    reads::{native::locks::prepared::Prepared, session::missing_reason},
};
use culprit_model::{
    derived_diagnosis::{DerivedUnseen, PreparedTransaction},
    plan::{DefinitionPayload, PayloadUnavailable},
    time::canonical_time,
};
use culprit_protocol::activity::{
    ActivityIndex, ActivityWaitOwner, MissingReason, PreviousRequest, TransactionWaitOwner,
};
use native::activity::payload;
#[derive(Clone)]
pub(super) struct Frame {
    pub rows: Vec<MysqlActivityPoint>,
    pub at: String,
    pub limited: bool,
    /// Whether InnoDB's list lacks some of the open transactions.
    pub gap: Option<ListGap>,
    /// What the server had as the statement of each session, whether it still ran or not.
    pub statements: Vec<(String, Statement)>,
}

/// The server was asked for this text and doesn't have it, or not any more.
const GONE: DefinitionPayload = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };

/// Tells a statement from every other one of the server: its thread, its number there and when it began.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Statement([u64; 3]);

impl Statement {
    fn from_native(row: &Rec) -> Result<Option<Self>> {
        let (thread, event, start) =
            (row.unsigned("thread_id")?, row.unsigned("event_id")?, row.unsigned("timer_start")?);
        Ok(thread.zip(event).zip(start).map(|((thread, event), start)| Self([thread, event, start])))
    }
}
pub(super) async fn root<R: QueryRead>(
    reader: &mut R,
    meta: &Metadata,
    focus: RequestOrigin<'_>,
    max_sql: usize,
    grammar: &culprit_model::GrammarProfile,
) -> Result<Frame> {
    let id = session_id(&focus.actor.session.id)?;
    let server = &meta.connection;
    let sql = native::activity::selected_request_query(server.flavor, payload::COLUMNS, 2);
    let mut raw = reader
        .read(&sql, vec![Value::UInt(max_sql as u64), Value::UInt(id), Value::from(server.names().listed()?)], 2)
        .await?;
    server.names().as_in_the_catalog(&mut raw, native::activity::DATABASES)?;
    decode(&raw, meta, Some((max_sql, grammar)), 1, &canonical_time(&meta.connection.at)?)
}
/// Every selected session with its open transaction. Its text comes later, from `add_texts`. If all of them are gone by
/// now, the answer has no time of its own and takes the one of the look before.
pub(super) async fn selected<R: QueryRead>(
    reader: &mut R,
    meta: &Metadata,
    ids: &[u64],
    before: &str,
) -> Result<Frame> {
    let lists = InnodbLists::of(meta.connection.flavor, &meta.connection.version);
    let sql = native::activity::selected_participants_query(ids.len(), ids.len() + 1, lists)?;
    let parameters = ids.iter().copied().map(Value::UInt).collect();
    let mut raw = reader.read(&sql, parameters, ids.len() + 1).await?;
    meta.connection.names().as_in_the_catalog(&mut raw, native::activity::DATABASES)?;
    for row in &raw {
        if !ids.contains(&native::integer(row, "id")?)
            || row.native_text("thread_type")?.as_deref() != Some("FOREGROUND")
        {
            return Err(CollectionStop::SourceChanged.error());
        }
    }
    decode(&raw, meta, None, ids.len(), before)
}

/// Adds what each session of a finished chain ran, or ran last if it's idle. The one that asks already has its own text. A
/// session that has sent something else since it was seen gets none, because the server only keeps the newest.
///
/// This is the last query of a question, so texts that are refused or late cost only themselves.
pub(super) async fn add_texts<R: QueryRead>(
    reader: &mut R,
    frame: &mut Frame,
    focus: RequestOrigin<'_>,
    budget: &CollectionBudget,
    grammar: &culprit_model::GrammarProfile,
    flavor: crate::reads::Flavor,
) -> Result<Option<MissingReason>> {
    let Frame { rows, statements, .. } = frame;
    let others = rows.iter_mut().filter(|row| row.key != *focus.actor && (row.idle || row.key.request.is_some()));
    let asked: Vec<_> = others
        .filter_map(|row| {
            let (_, statement) = statements.iter().find(|(session, _)| *session == row.key.session.id)?;
            Some((*statement, row))
        })
        .collect();
    if asked.is_empty() {
        return Ok(None);
    }
    let max_sql = statement_bytes(budget, asked.len());
    let mut parameters = vec![Value::UInt(max_sql as u64)];
    parameters.extend(asked.iter().map(|(Statement([thread, ..]), _)| Value::UInt(*thread)));
    let texts = match reader.read(&payload::texts_query(asked.len())?, parameters, asked.len() + 1).await {
        Ok(texts) => texts,
        Err(error) => return missing_reason(error).map(Some),
    };
    let texts = texts.iter().map(|text| Ok((Statement::from_native(text)?, text))).collect::<Result<Vec<_>>>()?;
    for (seen, row) in asked {
        match texts.iter().find(|(now, _)| *now == Some(seen)) {
            Some((_, text)) if row.idle => {
                row.previous = Some(payload::decode_previous(text, max_sql, grammar, flavor)?);
            }
            Some((_, text)) => add_text(row, text, max_sql, grammar)?,
            None if row.idle => row.previous = Some(PreviousRequest::Statement { text: GONE }),
            None => row.statement = GONE,
        }
        if !row.is_valid() {
            return Err(native::invalid());
        }
    }
    Ok(None)
}

/// Whether somebody waits for a transaction that seems to be prepared, because no session works in it.
pub(super) fn waits_for_prepared(frame: &Frame) -> bool {
    let mut owners = frame.rows.iter().flat_map(|row| &row.wait).flat_map(|wait| &wait.owners);
    owners.any(|owner| matches!(owner, ActivityWaitOwner::Transaction { owner: TransactionWaitOwner::Prepared, .. }))
}

pub(super) fn name_prepared(frame: &mut Frame, prepared: &Prepared) {
    for row in &mut frame.rows {
        for owner in row.wait.iter_mut().flat_map(|wait| &mut wait.owners) {
            let ActivityWaitOwner::Transaction { native_id, owner: owner @ TransactionWaitOwner::Prepared } = owner
            else {
                continue;
            };
            let known = match prepared {
                Prepared::Only(name) => PreparedTransaction::named(name.clone(), ["XA COMMIT", "XA ROLLBACK"]),
                // It was open at a crash, and the server hasn't begun to undo it yet.
                Prepared::None => {
                    *owner = TransactionWaitOwner::Recovery;
                    continue;
                }
                Prepared::Several => PreparedTransaction::OneOfSeveral,
                Prepared::NotTold => PreparedTransaction::NotTold,
            };
            row.session_context.unseen_owners.insert(native_id.clone(), DerivedUnseen::Prepared(known));
        }
    }
}

fn add_text(
    actor: &mut MysqlActivityPoint,
    row: &Rec,
    max_sql: usize,
    grammar: &culprit_model::GrammarProfile,
) -> Result<()> {
    let (text, raw_sql) = payload::decode(row, max_sql, grammar)?;
    actor.statement = text;
    actor.statement_maintenance =
        raw_sql.as_deref().map(|raw| culprit_model::StatementMaintenance::classify_for_grammar(raw, grammar));
    Ok(())
}

/// Together the texts of all participants stay within the answer, not only each of them.
fn statement_bytes(budget: &CollectionBudget, participants: usize) -> usize {
    (budget.max_sql_bytes as usize).min(budget.total_bytes as usize / (8 * participants.max(1)))
}

fn decode(
    raw: &[Rec],
    meta: &Metadata,
    text: Option<(usize, &culprit_model::GrammarProfile)>,
    limit: usize,
    before: &str,
) -> Result<Frame> {
    if raw.len() > limit + 1 {
        return Err(native::invalid());
    }
    let limited = raw.len() > limit;
    let mut at = None;
    let (mut rows, mut statements) = (Vec::new(), Vec::new());
    for row in raw.iter().take(limit) {
        let stamp = canonical_time(&native::text(row, "observed_at")?)?;
        if at.as_ref().is_some_and(|at| at != &stamp) {
            return Err(native::invalid());
        }
        at = Some(stamp);
        let mut actor = native::activity::decode(row, &meta.connection.database_name, true)?
            .ok_or_else(|| CollectionStop::SourceUnavailable.error())?;
        if let Some((max_sql, grammar)) = text
            && actor.key.request.is_some()
        {
            add_text(&mut actor, row, max_sql, grammar)?;
        }
        match native::activity::statement_number(row)?.and(Statement::from_native(row)?) {
            Some(statement) => statements.push((actor.key.session.id.clone(), statement)),
            // The server records nothing for this session, so there is no text to ask for.
            None if actor.idle => actor.previous = Some(PreviousRequest::Statement { text: GONE }),
            None => {}
        }
        if !actor.is_valid() {
            return Err(native::invalid());
        }
        rows.push(actor);
    }
    ActivityIndex::new(&rows)?;
    let gap = raw.first().map(ListGap::of).transpose()?.flatten();
    Ok(Frame { rows, at: at.unwrap_or_else(|| before.to_owned()), limited, gap, statements })
}
/// Why the transactions of some sessions in the answer are missing. Whoever has one open or waits for a row stands in the
/// list, if it's whole.
pub(super) fn missing_transactions(looks: [&Frame; 2], answer: &Frame) -> Option<ListGap> {
    let gap = looks.into_iter().find_map(|look| look.gap);
    gap.filter(|_| answer.rows.iter().any(|row| row.transaction_age_ms.is_none()))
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
