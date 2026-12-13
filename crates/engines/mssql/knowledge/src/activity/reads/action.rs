//! Confirm the native SQL Server session identity and local owner on the original connection.
//! Dispatch and one-shot shutdown stay with the owner of the native connection.
use super::session_context::{ESTABLISHED_SESSION_SQL, established_login};
use crate::local_source::Context;
use crate::row::{NativeRow, boolean, integer, optional_text, text};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::{ActivityKey, Error, ErrorCode, NativeActivityIdentity, Result, SessionAction};
use culprit_protocol::{CollectionStop, NativeReadContext, SessionActionOutcome, SessionActionTarget};

const ACTION_QUERIES: u32 = 8;
const ACTION_BYTES: u32 = 128 * 1024;
const ACTION_STATEMENT_TIMEOUT_MS: u32 = 2_000;
const ACTION_TOTAL_TIMEOUT_MS: u32 = 10_000;

/// An administrative operation can only use the original short-lived session.
pub fn budget() -> Result<culprit_protocol::CollectionBudget> {
    use culprit_protocol::CollectionBudget;
    let budget = CollectionBudget {
        max_queries: ACTION_QUERIES,
        page_bytes: ACTION_BYTES,
        total_bytes: ACTION_BYTES,
        statement_timeout_ms: ACTION_STATEMENT_TIMEOUT_MS,
        total_timeout_ms: ACTION_TOTAL_TIMEOUT_MS,
        ..Default::default()
    };
    budget.validate()?;
    Ok(budget)
}

fn target_sql() -> String {
    format!(
        r#"SELECT TOP (2) /* culprit */ s.session_id,
 CONVERT(varchar(40),CAST(s.login_time AS datetime2),126) AS session_generation,
 CAST(s.is_user_process AS bit) AS user_process,s.program_name,
 CAST(CASE WHEN s.session_id=@@SPID THEN 1 ELSE 0 END AS bit) AS own,
 CAST(CASE WHEN {ESTABLISHED_SESSION_SQL} THEN 1 ELSE 0 END AS bit) AS session_established
FROM sys.dm_exec_sessions s WHERE s.session_id=@P1 OPTION(MAXDOP 1)"#
    )
}

pub fn validate(target: &SessionActionTarget, action: SessionAction) -> Result<u64> {
    if action == SessionAction::Cancel {
        return Err(cancel_unsupported());
    }
    // Dispatch requires a known updateability value for the database guard.
    if !target.is_valid_for(action) || target.context.database_writable.is_none() {
        return Err(SessionActionTarget::unavailable());
    }
    let id = super::session_id(&target.activity.session.id, SessionActionTarget::unavailable)?;
    let generation = crate::sql_time::native_time(&target.activity.session.generation)?;
    if !established_login(&generation) {
        return Err(SessionActionTarget::unavailable());
    }
    Ok(id)
}

/// Only a current session matched against the caller's original target can supply dispatch parameters.
pub struct ConfirmedTarget {
    id: u64,
    parameters: Vec<SqlParameter>,
}

impl ConfirmedTarget {
    pub fn into_parameters(self) -> (u64, Vec<SqlParameter>) {
        (self.id, self.parameters)
    }
}

pub async fn confirm(
    reader: &mut impl SqlServerSession,
    host: &str,
    port: u16,
    target: &SessionActionTarget,
    action: SessionAction,
) -> Result<ConfirmedTarget> {
    let id = validate(target, action)?;
    let before = action_context(Context::read(reader, host, port).await)?;
    require_source(target, before.completed(&before)?, action)?;
    let current = current_session(reader, id).await?;
    target.require_current(
        &SessionActionTarget { context: before.completed(&before)?, activity: current.clone(), statement: None },
        action,
    )?;
    let after = action_context(before.recheck(reader, host, port).await)?;
    let context = action_context(before.completed(&after))?;
    target.require_current(&SessionActionTarget { context, activity: current, statement: None }, action)?;
    let database = target.context.target.database().ok_or_else(SessionActionTarget::unavailable)?;
    let writable = target.context.database_writable.ok_or_else(SessionActionTarget::unavailable)?;
    Ok(ConfirmedTarget {
        id,
        parameters: vec![
            SqlParameter::Integer(i64::try_from(id).map_err(|_| SessionActionTarget::unavailable())?),
            SqlParameter::Text(target.activity.session.generation.clone()),
            SqlParameter::Text(database.database.clone()),
            SqlParameter::Integer(if writable { 1 } else { 0 }),
        ],
    })
}

pub fn outcome(rows: &[NativeRow]) -> Result<SessionActionOutcome> {
    let [row] = rows else {
        return Err(SessionActionTarget::signal_failed());
    };
    if !boolean(row, "signalled")? {
        return Err(SessionActionTarget::changed());
    }
    Ok(SessionActionOutcome::SignalSent)
}

fn require_source(target: &SessionActionTarget, context: NativeReadContext, action: SessionAction) -> Result<()> {
    if !context.has_qualified_local_owner() {
        return Err(SessionActionTarget::unavailable());
    }
    target.require_current(
        &SessionActionTarget { context, activity: target.activity.clone(), statement: target.statement.clone() },
        action,
    )
}

fn action_context<T>(result: Result<T>) -> Result<T> {
    result.map_err(|error| {
        if CollectionStop::from_error(&error) == CollectionStop::SourceChanged {
            SessionActionTarget::changed()
        } else {
            error
        }
    })
}

async fn current_session<R: SqlServerSession>(reader: &mut R, id: u64) -> Result<ActivityKey> {
    let rows = reader
        .query(
            &target_sql(),
            vec![SqlParameter::Integer(i64::try_from(id).map_err(|_| SessionActionTarget::unavailable())?)],
            2,
        )
        .await
        .map_err(ReadError::into_error)?;
    let row = match rows.as_slice() {
        [] => return Err(session_gone(id)),
        [row] => row,
        _ => return Err(SessionActionTarget::changed()),
    };
    if boolean(row, "own")?
        || optional_text(row, "program_name")?.is_some_and(|program| program.eq_ignore_ascii_case("culprit"))
    {
        return Err(own_session(id));
    }
    if !boolean(row, "user_process")? {
        return Err(system_session(id));
    }
    if !boolean(row, "session_established")? {
        return Err(SessionActionTarget::changed());
    }
    let current = ActivityKey {
        session: NativeActivityIdentity {
            id: integer(row, "session_id")?.to_string(),
            generation: crate::sql_time::native_time(&text(row, "session_generation")?)?,
        },
        request: None,
        transaction: None,
    };
    if current.session.id != id.to_string() || !current.is_valid() {
        return Err(SessionActionTarget::changed());
    }
    Ok(current)
}

/// Cancelling a statement, which SQL Server can only do by ending its session.
pub fn cancel_unsupported() -> Error {
    Error::new(ErrorCode::Unsupported, culprit_model::t!("provider.mssql.session.cancel_unsupported"))
        .with_hint(culprit_model::t!("provider.mssql.session.cancel_unsupported.hint"))
}

pub fn session_gone(id: u64) -> Error {
    Error::not_found(culprit_model::t!("provider.mssql.session.gone", id = id.to_string()))
}

pub fn own_session(id: u64) -> Error {
    Error::invalid(culprit_model::t!("provider.mssql.session.own", id = id.to_string()))
}

pub fn system_session(id: u64) -> Error {
    Error::invalid(culprit_model::t!("provider.mssql.session.system", id = id.to_string()))
}
