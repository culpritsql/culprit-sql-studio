//! Exact current event facts; stage names never establish temporary storage, statement identity or causality.
use crate::names::Names;
use crate::reads::session::Value;
use crate::reads::{
    Flavor, native,
    session::{QueryRead, Rec},
};
use crate::request_work::{self, MysqlCurrentRequestWork, MysqlCurrentRequestWorkObservation, MysqlStageObservation};
use culprit_model::Result;

pub(super) struct StatementPoint {
    pub observation: MysqlCurrentRequestWorkObservation,
    pub state: String,
    pub sql: Option<String>,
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
    let (statement, sql) = native::activity::payload::decode(row, sql_bytes, grammar)?;
    let observation = request_work::decode_statement(
        row,
        request_work::StatementActor {
            key: &actor.key,
            scope: actor.scope,
            statement_identity: actor.statement_identity.as_ref().ok_or_else(native::invalid)?,
            database,
        },
        statement,
    )?;
    Ok(StatementRead::Observed(Box::new(StatementPoint { observation, state: actor.state, sql })))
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
