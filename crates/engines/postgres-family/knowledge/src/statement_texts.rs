//! The SQL of the statements that a server counts by their ID, as its sessions show it.
//!
//! `pg_stat_statements` reads the texts of all its statements from a file, even for a single one. `pg_stat_activity` has
//! the running or last statement of every session in memory, with the ID that the counters use. So after its sessions a
//! poll asks for the texts that nobody knows yet, and the counters get their SQL from there. Only the ID connects the
//! two. Texts are never compared.
//!
//! A session shows only its last statement. After a transaction that is the `COMMIT`, so a statement in a transaction is
//! seen while it runs or while the transaction waits for its client.
//! <https://www.postgresql.org/docs/current/monitoring-stats.html#MONITORING-PG-STAT-ACTIVITY-VIEW>
use crate::{
    activity_point::BackendPoint, read_sql::iso_micros, session_text::TextColumns, statement_history::StatementRead,
    statements::NativeStatementText,
};
use culprit_model::{
    ActivityScopeBasis, ErrorDetail, GrammarProfile, NativeQueryIdentity, NativeValue, Result, UtcInstant,
    coverage::UnreadAnswer,
    error_detail::StatementProblem,
    plan::{DefinitionPayload, PayloadUnavailable},
    sql::{single_statement_for_grammar, statement_spans},
    time::{ObservationBounds, canonical_time},
};
use culprit_protocol::{
    CollectionStop, CollectionTarget, NativeRow,
    activity::ActivityFrame,
    query_definitions::{
        DefinitionSource, NativeDefinitionIdentity, QueryDefinition,
        seen::{SeenStatement, SeenStatements},
    },
    text_query::{ArrayParameter, TimedQuery},
};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

/// What one poll asks for. The others stay unknown until the next one.
const MAX_ASKED: usize = 50;
const MAX_BYTES: usize = 256 * 1024;
const MAX_TEXT_BYTES: usize = 16 * 1024;
/// A name can wait for the next poll, the server's own work can't.
const TIME_LIMIT: Duration = Duration::from_millis(300);
/// If a poll took longer, its server has enough to do.
const SLOW_POLL: Duration = Duration::from_secs(1);
/// How long an answer without the whole text of a statement counts. Another session can show more of it.
const ASKED_AGAIN_AFTER: Duration = Duration::from_secs(24 * 60 * 60);
/// What one read of the counters carries. The texts of all its leading statements rarely need as much.
const MAX_SHOWN_BYTES: usize = 32 * 1024;
/// Saved with a text if the session belonged to another user than the entry of the counters.
const USER_OF_THE_TEXT: &str = "text-of-userid";
const TEXT: TextColumns = TextColumns { text: "query", bytes: "query_bytes", cut: "query_cut" };

/// The texts of the statements in `$1`, the first ones first. Of several sessions with the same one, the shortest text
/// counts: a longer one can hold more statements. `usesysid` is the number that the counters call `userid`.
pub fn sql() -> String {
    format!(
        "WITH shown AS (SELECT DISTINCT ON (s.query_id) s.query_id,s.usesysid,s.query,
            pg_catalog.array_position($1::int8[],s.query_id) AS place
            FROM pg_catalog.pg_stat_activity s WHERE s.query_id=ANY($1::int8[]) AND s.pid<>pg_catalog.pg_backend_pid()
            AND s.datid=(SELECT oid FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database())
            ORDER BY s.query_id,pg_catalog.octet_length(s.query)),
        sized AS (SELECT shown.*,sum(CASE WHEN pg_catalog.octet_length(query)<={MAX_TEXT_BYTES}
            THEN pg_catalog.octet_length(query) ELSE 0 END) OVER (ORDER BY place) AS bytes_so_far FROM shown)
        SELECT {} AS observed_at,a.query_id::text AS query_id,a.usesysid::text AS user_id,{}
        FROM sized a WHERE a.bytes_so_far<={MAX_BYTES} ORDER BY a.place LIMIT {MAX_ASKED}",
        iso_micros("pg_catalog.clock_timestamp()"),
        TEXT.select("true", MAX_TEXT_BYTES),
    )
}

/// Asks for the SQL of the statements that this poll saw and nobody knows. The poll is complete without it, so a failure
/// only costs their names, and the poll says why.
pub async fn learn<R: TimedQuery>(
    reader: &mut R,
    seen: &dyn SeenStatements,
    grammar: &GrammarProfile,
    frame: &mut ActivityFrame<BackendPoint>,
) {
    if has_time(frame) {
        frame.snapshot.coverage.unread_texts = ask(reader, seen, grammar, frame).await.err();
    }
}

/// What a session has shown of an entry of the counters. The entry can be another user's.
pub struct KnownStatement {
    identity: NativeQueryIdentity,
    seen: SeenStatement,
}

impl KnownStatement {
    pub fn identity(&self) -> &NativeQueryIdentity {
        &self.identity
    }

    pub fn bind(self, source: &impl DefinitionSource) -> Result<QueryDefinition> {
        let Self { identity, seen } = self;
        let is_own = identity.qualifiers.get("userid") == Some(&seen.user_id);
        let another = (!is_own).then(|| (USER_OF_THE_TEXT.to_owned(), seen.user_id.into()));
        Ok(QueryDefinition {
            id: identity.definition_id(source)?,
            origin: seen.origin,
            monitoring_template_id: seen.monitoring_template_id,
            identity,
            variant_family: None,
            context: another.into_iter().collect(),
            context_available: false,
            source_text_bytes: seen.source_text_bytes,
            sql: seen.sql,
        })
    }
}

/// The same ID of two users can mean two tables with one name, each found through the search path of its own user.
pub fn is_of_another_user(context: &BTreeMap<String, NativeValue>) -> bool {
    context.contains_key(USER_OF_THE_TEXT)
}

/// Whether the sessions of this release of PostgreSQL name their statement as `pg_stat_statements` does.
pub fn sessions_name_statements(version: u32) -> bool {
    version >= 140_000
}

/// The SQL that sessions have shown of the statements that lead this read. The caller asks after the last rows. If the
/// store fails, the counters are worth the same, and `unread` says why they have no SQL.
pub async fn known_of(
    read: &StatementRead,
    seen: &dyn SeenStatements,
    database: &CollectionTarget,
    unread: &mut Option<UnreadAnswer>,
) -> Option<Vec<KnownStatement>> {
    match known(seen, database, read.leading().cloned().collect()).await {
        Ok(known) => Some(known).filter(|known| !known.is_empty()),
        Err(why) => {
            *unread = Some(why);
            None
        }
    }
}

/// The first ones come first, and a text that doesn't fit stays out.
async fn known(
    seen: &dyn SeenStatements,
    database: &CollectionTarget,
    leading: Vec<NativeQueryIdentity>,
) -> std::result::Result<Vec<KnownStatement>, UnreadAnswer> {
    let ids: Vec<_> = leading.iter().map(|identity| identity.query_id.clone()).collect();
    let answers = if ids.is_empty() { vec![] } else { seen.known(database, &ids).await.map_err(not_stored)? };
    let mut left = MAX_SHOWN_BYTES;
    let known = leading.into_iter().zip(answers).filter_map(|(identity, seen)| {
        let seen = seen.filter(|seen| seen.query_id == identity.query_id)?;
        left = left.checked_sub(seen.sql.shown_text().map_or(0, |text| text.len()))?;
        Some(KnownStatement { identity, seen })
    });
    Ok(known.collect())
}

fn not_stored(_: culprit_model::Error) -> UnreadAnswer {
    UnreadAnswer::Stopped(CollectionStop::StorageFailed)
}

fn has_time(frame: &ActivityFrame<BackendPoint>) -> bool {
    let took = ObservationBounds::new(&frame.context.observed_from, &frame.context.observed_until);
    frame.snapshot.cut_off().is_none() && took.is_some_and(|took| took.duration_at_most(SLOW_POLL))
}

async fn ask<R: TimedQuery>(
    reader: &mut R,
    seen: &dyn SeenStatements,
    grammar: &GrammarProfile,
    frame: &ActivityFrame<BackendPoint>,
) -> std::result::Result<(), UnreadAnswer> {
    let database = &frame.context.target;
    let shown = shown_most_first(&frame.rows);
    let mut unknown = unknown(seen, database, &shown, &frame.context.observed_until).await.map_err(not_stored)?;
    unknown.truncate(MAX_ASKED);
    if unknown.is_empty() {
        return Ok(());
    }
    let answers = read(reader, &unknown, grammar).await.map_err(|error| UnreadAnswer::because_of(&error))?;
    // A session that has gone on to another statement has no answer. The next poll asks again if somebody shows it.
    if answers.is_empty() { Ok(()) } else { seen.keep(database, answers).await.map_err(not_stored) }
}

async fn read<R: TimedQuery>(
    reader: &mut R,
    unknown: &[String],
    grammar: &GrammarProfile,
) -> Result<Vec<SeenStatement>> {
    let ids = unknown.iter().map(|id| id.parse().map_err(|_| invalid())).collect::<Result<_>>()?;
    reader.shorten_statements(TIME_LIMIT);
    let rows = reader.query_array_rows(&sql(), ArrayParameter::Signed(ids), MAX_ASKED).await?;
    let answers = rows.iter().map(|row| decode(row, grammar)).collect::<Result<Vec<_>>>()?;
    let named: BTreeSet<_> = answers.iter().map(|answer| &answer.query_id).collect();
    if named.len() != answers.len() || !answers.iter().all(|answer| unknown.contains(&answer.query_id)) {
        return Err(invalid());
    }
    Ok(answers)
}

/// The IDs that the sessions of this database show, those of most sessions first. Zero stands for no ID.
fn shown_most_first(rows: &[BackendPoint]) -> Vec<String> {
    let mut sessions = BTreeMap::<&str, usize>::new();
    for row in rows.iter().filter(|row| row.scope == ActivityScopeBasis::SessionDatabase) {
        if let Some(id) = row.query_hash.as_deref().filter(|id| *id != "0") {
            *sessions.entry(id).or_default() += 1;
        }
    }
    let mut ids: Vec<_> = sessions.into_iter().collect();
    ids.sort_by_key(|(_, sessions)| Reverse(*sessions));
    ids.into_iter().map(|(id, _)| id.to_owned()).collect()
}

async fn unknown(
    seen: &dyn SeenStatements,
    database: &CollectionTarget,
    ids: &[String],
    now: &str,
) -> Result<Vec<String>> {
    if ids.is_empty() {
        return Ok(vec![]);
    }
    let known = seen.known(database, ids).await?;
    if known.len() != ids.len() {
        return Err(invalid());
    }
    let open = |answer: &Option<SeenStatement>| answer.as_ref().is_none_or(|answer| is_asked_again(answer, now));
    Ok(ids.iter().zip(&known).filter(|(_, answer)| open(answer)).map(|(id, _)| id.clone()).collect())
}

/// The whole text of a statement stays what it is. Its ID changes with it.
fn is_asked_again(answer: &SeenStatement, now: &str) -> bool {
    let age = ObservationBounds::new(answer.seen_at.as_str(), now).and_then(|bounds| bounds.duration());
    answer.sql.whole_text().is_none() && age.is_none_or(|age| age >= ASKED_AGAIN_AFTER)
}

fn decode(row: &impl NativeRow, grammar: &GrammarProfile) -> Result<SeenStatement> {
    let required = |name: &str| row.value(name).flatten().ok_or_else(invalid);
    let text = TEXT.read(row, MAX_TEXT_BYTES)?;
    let text = text.unwrap_or(NativeStatementText::Unavailable(PayloadUnavailable::Missing));
    let (origin, monitoring_template_id) = text.origin(grammar);
    let sql = if text.text().is_some_and(|raw| holds_several(raw, grammar)) {
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::SeveralStatements }
    } else {
        text.payload(grammar)
    };
    required("user_id")?.parse::<u32>().map_err(|_| invalid())?;
    Ok(SeenStatement {
        query_id: required("query_id")?.to_owned(),
        user_id: required("user_id")?.to_owned(),
        seen_at: UtcInstant::parse(&canonical_time(required("observed_at")?)?)?,
        origin,
        monitoring_template_id,
        source_text_bytes: row.value(TEXT.bytes).flatten().map(str::to_owned),
        sql,
    })
}

/// A client can send several statements at once. Every session shows all of them then, with the ID of the one that runs.
/// If the server has cut the text, others can stand behind the cut, and nobody can tell.
fn holds_several(text: &str, grammar: &GrammarProfile) -> bool {
    match single_statement_for_grammar(text, grammar) {
        Ok(_) => false,
        Err(error) if error.detail == Some(ErrorDetail::Statement(StatementProblem::Multiple)) => true,
        // The text ends within a value or a comment. A statement that ended before it says that this is another one.
        Err(_) => statement_spans(text, grammar).iter().any(|statements| !statements.is_empty()),
    }
}

fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests;
