//! What a read still lacks while the server refuses its own lists, and whose statement is the reason. See
//! [`crate::reads::server_lists`].
use super::MysqlActivityPoint;
use crate::{
    innodb_transactions::{LOCK_WAIT, gaps::EarlierPolls},
    lock_capture::status_holder::{StatusTransactions, TransactionTimes},
    reads::{
        native::{activity::row_waits::read_status, integer},
        server_lists,
        session::{QueryRead, Rec},
    },
};
use culprit_model::{
    Counter, Result,
    coverage::UnreadAnswer,
    error::SourceRefusal,
    sql::lexer::{self, LexError},
};

/// Gives each open transaction the number, the start and the wait that InnoDB's status text has for it, as the server's own
/// list would. Whether that leaves out since when somebody waits, or the number of a transaction that its session has left
/// open: a poll tells such a one from the next only by that.
pub(crate) fn add_times(status: Option<&StatusTransactions>, rows: &mut [MysqlActivityPoint]) -> bool {
    let mut lacks_something = false;
    for row in rows.iter_mut().filter(|row| row.open_transactions.is_some()) {
        let times = times(status, row.key.session.id.parse().ok());
        if let Some(age) = times.age_ms() {
            row.transaction_age_ms = Some(Counter::new(age));
        }
        if row.idle {
            if let Some(number) = times.number {
                row.key.transaction = Some(number.to_string());
            }
            lacks_something |= row.key.transaction.is_none();
        }
        if let Some(wait) = row.wait.as_mut().filter(|wait| wait.native_type.as_deref() == Some(LOCK_WAIT)) {
            wait.elapsed_ms = times.waited_ms.map(Counter::new).or(wait.elapsed_ms);
            lacks_something |= wait.elapsed_ms.is_none();
        }
    }
    lacks_something
}

fn times(status: Option<&StatusTransactions>, session: Option<u64>) -> TransactionTimes {
    status.zip(session).and_then(|(status, session)| status.sessions.get(&session)).copied().unwrap_or_default()
}

/// What a poll lacks although it has asked InnoDB's status text too.
pub(super) struct Lacking {
    is_cut: bool,
    can_ask: bool,
}

impl Lacking {
    /// Names whose statement is the reason. A poll can do without that, so it comes last and needs a query that is left over.
    pub(super) async fn because_of<R: QueryRead>(self, reader: &mut R) -> UnreadAnswer {
        let has_room = self.can_ask && reader.queries_left() > 0;
        let session = if has_room { whose_statement(reader).await } else { None };
        UnreadAnswer::Refused(Box::new(server_lists::unshown(session, self.is_cut)))
    }
}

/// Adds that to the `rows` of a poll. If so many wait that nobody asked who they are, the poll reads the text at its end and
/// says itself what it lacks.
pub(super) async fn complete_a_poll<R: QueryRead>(
    reader: &mut R,
    earlier: &mut EarlierPolls,
    rows: &mut [MysqlActivityPoint],
) -> Option<Lacking> {
    if rows.iter().all(|row| row.open_transactions.is_none()) {
        return None;
    }
    let mut status = Ok(None);
    if earlier.status.may_ask() {
        status = read_status(reader).await;
        if status.is_ok() {
            earlier.status.answered();
        }
    }
    // After an answer that didn't come, there can be no connection left to ask on.
    let can_ask = status.is_ok();
    let status = status.ok().flatten();
    add_times(status.as_ref(), rows).then(|| Lacking { is_cut: is_cut(status.as_ref()), can_ask })
}

/// The same for the rows of `activity::live_query`.
pub(crate) async fn complete_the_live_view<R: QueryRead>(
    reader: &mut R,
    rows: &mut [Rec],
) -> Result<Option<SourceRefusal>> {
    const STATE: &str = "trx_state";
    let states: Vec<_> = rows.iter().map(|row| row.native_text(STATE)).collect::<Result<_>>()?;
    if states.iter().all(Option::is_none) {
        return Ok(None);
    }
    let status = read_status(reader).await;
    let can_ask = status.is_ok();
    let status = status.ok().flatten();
    let mut lacks_something = false;
    for (row, state) in rows.iter_mut().zip(states) {
        let Some(state) = state else { continue };
        let times = times(status.as_ref(), Some(integer(row, "id")?));
        if let Some(age) = times.age_ms() {
            row.replace("trx_ms", age.into())?;
        }
        if let Some(waited) = times.waited_ms {
            row.replace("row_wait_ms", waited.into())?;
        }
        lacks_something |= state == LOCK_WAIT && times.waited_ms.is_none();
    }
    if !lacks_something {
        return Ok(None);
    }
    let session = if can_ask { whose_statement(reader).await } else { None };
    Ok(Some(server_lists::unshown(session, is_cut(status.as_ref()))))
}

fn is_cut(status: Option<&StatusTransactions>) -> bool {
    status.is_some_and(|status| status.cut)
}

const MOST: usize = 200;

/// The running statements as far as the Performance Schema can show them, because the reader asks that one by now. It ends
/// each statement after 1,024 bytes or before the first character that the server's own list can't show. A letter takes at most
/// three bytes in the character set of both.
pub(crate) fn running_statements_sql() -> String {
    format!(
        "/* culprit */ SELECT ID AS id,INFO AS info FROM information_schema.PROCESSLIST WHERE COMMAND IN ('Query','Execute')
        AND ID<>CONNECTION_ID() AND LENGTH(INFO)<1021 ORDER BY TIME DESC,ID LIMIT {MOST}"
    )
}

/// The session whose statement the server can't show: its text ends inside a value, a name or a comment, as no statement does
/// that runs. The texts have values of the application, so they are only read here.
async fn whose_statement<R: QueryRead>(reader: &mut R) -> Option<u64> {
    let rows = reader.read(&running_statements_sql(), vec![], MOST).await.ok()?;
    let is_cut = |row: &&Rec| row.native_text("info").ok().flatten().is_some_and(|text| ends_inside_quotes(&text));
    rows.iter().find(is_cut).and_then(|row| integer(row, "id").ok())
}

/// No statement that runs does.
fn ends_inside_quotes(sql: &str) -> bool {
    let grammar = culprit_mysql_portable::PROFILE.grammar();
    grammar.modes.iter().all(|mode| {
        let end = lexer::lex_with_spans(sql, grammar, *mode, &mut Vec::new(), &mut |_| {}, &mut |_| {}, &mut |_| {});
        matches!(end, Err(LexError::UnclosedQuote | LexError::UnclosedComment))
    })
}

#[cfg(test)]
mod tests;
