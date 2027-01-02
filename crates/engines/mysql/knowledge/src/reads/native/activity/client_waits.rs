//! Which requests of a poll wait for their client, what they have sent, and which application that is.
//!
//! The poll's own rows can't say it. Their table has the state `executing` then on MySQL, and none on MariaDB. Only the list of
//! processes says that the server writes to a client, so that's a question of its own.
use super::{MysqlActivityPoint, integer, wait_without_a_time};
use crate::{
    activity::{CLIENT_WAIT_STATES, of_database, wait_for_the_client},
    names,
    reads::{
        Flavor,
        native::metadata::ConnectionContext,
        session::{QueryRead, Rec},
    },
};
use culprit_check_kit::incident_limit::WaitLimit;
use culprit_model::{ClientName, Counter, Error, ErrorCode, Result, coverage::UnreadAnswer, limits::MAX_RESULT_ROWS};
use culprit_protocol::activity::MOST_SESSIONS;
use std::collections::BTreeMap;

/// Only a request that has run for so long is worth the question. Two looks that lie so far apart show that a client has
/// stopped, so no incident can come from a shorter one. Most servers have none of these at most times, and then nobody reads
/// their list of processes.
const WORTH_ASKING_MS: u64 = match WaitLimit::CLIENT.stands_still {
    Some(limit) => limit.apart_ms,
    None => WaitLimit::CLIENT.lasts_ms,
};

/// Everybody in the database who waits for a client, whoever has run longest first: the statement and what it has sent, and
/// with `applications` also what the client calls itself. A session inside a call has a row for each of its statements. It has a
/// place for the database, see [`of_database`].
///
/// The server makes its list of processes anew for each question and looks at every session for it. Until it's done, nobody
/// can connect to MariaDB, and on MySQL a session that ends keeps its place. `performance_schema.processlist` of MySQL 8 holds
/// nobody up, but it has the same state as the table of the poll. The other tables are only read if somebody waits.
pub(crate) fn query(flavor: Flavor, applications: bool) -> String {
    let states = CLIENT_WAIT_STATES.iter().map(|state| format!("'{state}'")).collect::<Vec<_>>().join(",");
    among(flavor, &format!("STATE IN ({states})"), applications)
}

/// The same about everybody who runs something, for a server that refuses its list. Then only [`STATES_SQL`] says who waits.
pub(crate) fn running_query(applications: bool) -> String {
    among(Flavor::Mysql, "COMMAND IN ('Query','Execute')", applications)
}

/// The state of every session. MySQL 9.7 answers this command also while it refuses its list. The answer has the first 100
/// letters of each statement too, and nobody reads them.
pub(crate) const STATES_SQL: &str = "SHOW PROCESSLIST";

fn among(flavor: Flavor, who: &str, applications: bool) -> String {
    let (application, clients) = if applications {
        (
            "LEFT(a.ATTR_VALUE,255)",
            "
        LEFT JOIN performance_schema.session_connect_attrs a ON a.PROCESSLIST_ID=p.ID AND a.ATTR_NAME='program_name'",
        )
    } else {
        ("NULL", "")
    };
    format!(
        "/* culprit */ SELECT p.ID AS id,p.STATE AS state,s.EVENT_ID AS event_id,s.ROWS_SENT AS rows_sent,
        {application} AS application
        FROM (SELECT ID,STATE,TIME FROM information_schema.PROCESSLIST WHERE {database}=CAST(? AS BINARY) AND {who}
          ORDER BY TIME DESC,ID LIMIT {MOST_SESSIONS}) p
        LEFT JOIN performance_schema.threads t ON t.PROCESSLIST_ID=p.ID
        LEFT JOIN performance_schema.events_statements_current s ON s.THREAD_ID=t.THREAD_ID{clients}
        ORDER BY p.TIME DESC,p.ID LIMIT {MOST_SESSIONS}",
        database = names::typed(flavor, "DB"),
    )
}

/// What the rows of the poll don't say themselves about those who wait for their client.
#[derive(Default, Debug, PartialEq, Eq)]
pub struct Answered {
    pub waiting: u32,
    /// Why nobody knows who waits, or which application that is.
    pub unread: Option<UnreadAnswer>,
}

/// Asks only if a request of the poll has run for long and doesn't wait for anything else, and adds the answers to its row.
pub(super) async fn ask<R: QueryRead>(
    reader: &mut R,
    server: &ConnectionContext,
    rows: &mut [MysqlActivityPoint],
) -> Answered {
    if !rows.iter().any(is_worth_asking) {
        return Answered::default();
    }
    let (mut unread, mut states) = (None, None);
    let mut answer = clients(reader, server, true, &mut states).await;
    if let Err(error) = &answer {
        unread = Some(UnreadAnswer::because_of(error));
        if error.code == ErrorCode::PermissionDenied {
            // The poll has read the other tables already, so only the names of the applications can be refused.
            answer = clients(reader, server, false, &mut states).await;
        }
    }
    let answer = answer.unwrap_or_default();
    let mut waiting = 0;
    for row in rows.iter_mut().filter(|row| is_worth_asking(row)) {
        waiting += u32::from(answer.get(&row.key.session.id).is_some_and(|client| client.add_to(row)));
    }
    Answered { waiting, unread }
}

/// The server measures the time of a statement unless somebody turned that off. Nobody knows then how long it runs.
fn is_worth_asking(row: &MysqlActivityPoint) -> bool {
    let is_long = || row.elapsed_ms.is_none_or(|elapsed| elapsed.get() >= WORTH_ASKING_MS);
    row.key.request.is_some() && row.wait.is_none() && is_long()
}

/// A session that waits for its client.
struct Waiting {
    state: &'static str,
    application: Option<String>,
    /// Each statement that it runs, with the rows that it has sent. A call has more than one.
    statements: Vec<(String, Option<Counter>)>,
    /// Nobody knows whether these are all.
    is_cut: bool,
}

impl Waiting {
    /// Whether it still ran the statement of the poll.
    fn add_to(&self, row: &mut MysqlActivityPoint) -> bool {
        let request = row.key.request.as_ref().map(|request| &request.id);
        let Some((_, sent)) = self.statements.iter().find(|(id, _)| Some(id) == request) else { return false };
        // A procedure doesn't count the rows that the statements inside it send, so of such a call nobody knows them.
        if let (1, false, Some(counters)) = (self.statements.len(), self.is_cut, &mut row.request_counters) {
            counters.rows_sent = *sent;
        }
        if let (Some(name), Some(client)) = (&self.application, &mut row.client) {
            client.application = Some(ClientName::from(name.as_str()));
        }
        // The server counts the seconds of the statement, so nobody knows since when it waits.
        row.wait = Some(wait_without_a_time(self.state));
        row.state = self.state.to_owned();
        true
    }
}

/// The `states` of everybody who waits for a client are asked for once, and only if the server refuses its list.
async fn clients<R: QueryRead>(
    reader: &mut R,
    server: &ConnectionContext,
    applications: bool,
    states: &mut Option<BTreeMap<u64, &'static str>>,
) -> Result<BTreeMap<String, Waiting>> {
    let (database, most) = (server.names().listed()?, MOST_SESSIONS as usize);
    let waits = |row: &Rec| Ok::<_, Error>(row.native_text("state")?.as_deref().and_then(wait_for_the_client));
    let mut answer = vec![];
    if !reader.lists_are_refused() {
        answer = reader.read(&of_database(&query(server.flavor, applications), database)?, vec![], most).await?;
    }
    if reader.lists_are_refused() {
        if states.is_none() {
            let mut waiting = BTreeMap::new();
            for row in reader.read(STATES_SQL, vec![], MAX_RESULT_ROWS).await? {
                if let Some(state) = waits(&row)? {
                    waiting.insert(integer(&row, "id")?, state);
                }
            }
            *states = Some(waiting);
        }
        if states.as_ref().is_none_or(BTreeMap::is_empty) {
            return Ok(BTreeMap::new());
        }
        answer = reader.read(&of_database(&running_query(applications), database)?, vec![], most).await?;
    }
    let mut clients = BTreeMap::<String, Waiting>::new();
    let mut last = None;
    for row in &answer {
        let id = integer(row, "id")?;
        let state = states.as_ref().map_or_else(|| waits(row), |waiting| Ok(waiting.get(&id).copied()))?;
        let Some(state) = state else { continue };
        let id = id.to_string();
        let application = row.native_text("application")?.filter(|name| !name.is_empty());
        let new = Waiting { state, application, statements: vec![], is_cut: false };
        let client = clients.entry(id.clone()).or_insert(new);
        if let Some(statement) = row.unsigned("event_id")? {
            client.statements.push((statement.to_string(), row.unsigned("rows_sent")?.map(Counter::new)));
        }
        last = Some(id);
    }
    if answer.len() >= MOST_SESSIONS as usize
        && let Some(client) = last.and_then(|id| clients.get_mut(&id))
    {
        client.is_cut = true;
    }
    Ok(clients)
}

#[cfg(test)]
mod tests;
