//! Exact current event facts; stage names never establish temporary storage, statement identity or causality.
use crate::names::Names;
use crate::reads::session::Value;
use crate::reads::{
    Flavor, native,
    session::{QueryRead, Rec},
};
use crate::request_work::{self, MysqlCurrentRequestWork, MysqlCurrentRequestWorkObservation, MysqlStageObservation};
use culprit_model::{
    Result,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_protocol::request_work::RequestOrigin;

pub(super) struct StatementPoint {
    pub observation: MysqlCurrentRequestWorkObservation,
    pub state: String,
    pub sql: Option<String>,
    pub has_listed_text: bool,
}
impl StatementPoint {
    /// The server reads the list of sessions before the statement beside it. So only a look before this one can say whether
    /// the text is of this statement, or of the one that the session ran a moment earlier.
    pub fn comes_after(&mut self, earlier_look: Option<RequestOrigin<'_>>) {
        if earlier_look.is_none() && self.has_listed_text {
            self.sql = None;
            self.observation.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::SessionMovedOn };
        }
    }
    /// The same statement at a later look. If it just ends, the list has its text no longer.
    pub fn seen_again(&mut self, later: Self) {
        if later.sql.is_some() {
            self.sql = later.sql;
            self.observation.statement = later.observation.statement;
        }
    }
}
pub(super) enum StatementRead {
    Observed(Box<StatementPoint>),
    Idle,
    Foreign,
    NotObserved,
    Unavailable,
}

pub(super) async fn statement<R: QueryRead>(
    reader: &mut R,
    session: u64,
    names: Names<'_>,
    instrumented: bool,
    sql_bytes: usize,
    grammar: &culprit_model::dialect::GrammarProfile,
) -> Result<StatementRead> {
    let sql = request_work::statement_query(names.flavor);
    let parameters = vec![Value::UInt(sql_bytes as u64), Value::UInt(session), names.listed()?.into()];
    let mut rows = reader.read(&sql, parameters, 2).await?;
    names.as_in_the_catalog(&mut rows, native::activity::DATABASES)?;
    match rows.as_slice() {
        [] => Ok(StatementRead::NotObserved),
        [row] => decode(row, names.database, instrumented, sql_bytes, grammar),
        _ => Err(native::invalid()),
    }
}

fn decode(
    row: &Rec,
    database: &str,
    instrumented: bool,
    sql_bytes: usize,
    grammar: &culprit_model::dialect::GrammarProfile,
) -> Result<StatementRead> {
    let Some(actor) = native::activity::decode(row, database, instrumented)? else {
        return Ok(StatementRead::Unavailable);
    };
    if actor.database.as_deref() != Some(database) {
        return Ok(StatementRead::Foreign);
    }
    if actor.key.request.is_none() {
        return Ok(if actor.idle { StatementRead::Idle } else { StatementRead::Unavailable });
    };
    // An explicit foreign request schema cannot inherit the session default database. Missing native request
    // schema remains the weaker SessionDatabase context supplied by the shared Activity decoder.
    let text = native::activity::payload::decode(row, sql_bytes, grammar)?;
    let observation = request_work::decode_statement(
        row,
        request_work::StatementActor {
            key: &actor.key,
            scope: actor.scope,
            statement_identity: actor.statement_identity.as_ref().ok_or_else(native::invalid)?,
            database,
        },
        text.masked,
    )?;
    let point = StatementPoint { observation, state: actor.state, sql: text.raw, has_listed_text: text.is_listed };
    Ok(StatementRead::Observed(Box::new(point)))
}

pub(super) async fn stage<R: QueryRead>(
    reader: &mut R,
    request: &MysqlCurrentRequestWork,
    flavor: Flavor,
    version: &str,
) -> Result<MysqlStageObservation> {
    // MariaDB documents timers and parent events, but not MySQL's stage work columns. MySQL introduced these
    // columns in 5.7.5. Native availability does not authorize changing consumers or instruments.
    // https://dev.mysql.com/worklog/task/?id=7415
    // https://mariadb.com/docs/server/reference/system-tables/performance-schema/performance-schema-tables/performance-schema-events_stages_current-table
    let rows = reader
        .read(
            &request_work::stage_query(flavor, version),
            vec![Value::UInt(request.thread_id.parse().map_err(|_| native::invalid())?)],
            2,
        )
        .await?;
    match rows.as_slice() {
        [] => Ok(MysqlStageObservation::NotObserved),
        [row] => request_work::decode_stage(row, request),
        _ => Err(native::invalid()),
    }
}

#[cfg(test)]
mod tests;
