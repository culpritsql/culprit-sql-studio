//! Confirm and dispatch once on the same connection. Never retry a dispatched KILL.
use crate::{
    conn::Pool,
    read::{NativeRead, ReadError, ReadSession},
};
use culprit_model::{Result, SessionAction};
use culprit_mssql_knowledge::activity::reads::{action, session_context::ESTABLISHED_SESSION_SQL};
use culprit_protocol::{SessionActionOutcome, SessionActionTarget};

pub(crate) async fn interrupt(
    pool: &std::sync::Arc<Pool>,
    host: &str,
    port: u16,
    target: &SessionActionTarget,
    action: SessionAction,
) -> Result<SessionActionOutcome> {
    action::validate(target, action)?;
    let budget = crate::execution::action_budget()?;
    let mut reader = ReadSession::new(pool.clone(), budget);
    interrupt_from(&mut reader, host, port, target, action).await
}

async fn interrupt_from<R: NativeRead>(
    reader: &mut R,
    host: &str,
    port: u16,
    target: &SessionActionTarget,
    action: SessionAction,
) -> Result<SessionActionOutcome> {
    let result = signal(reader, host, port, target, action).await;
    culprit_mssql_knowledge::session::finish(reader, result).await
}

async fn signal<R: NativeRead>(
    reader: &mut R,
    host: &str,
    port: u16,
    target: &SessionActionTarget,
    action: SessionAction,
) -> Result<SessionActionOutcome> {
    let confirmed = action::confirm(reader, host, port, target, action).await?;
    let (id, parameters) = confirmed.into_parameters();
    let rows = reader.query(&guarded_kill(id), parameters, 1).await.map_err(ReadError::into_error)?;
    action::outcome(&rows)
}

fn guarded_kill(id: u64) -> String {
    // KILL cannot bind its SPID argument. Only the parsed integer enters this fixed administrative template.
    // Even in one batch, the predicate and KILL are not an atomic compare-and-signal primitive.
    let generation_matches = crate::sql_time::native_time_matches("s.login_time", "@P2");
    format!(
        r#"DECLARE /* culprit */ @signalled bit=0;
IF DB_NAME()=@P3
 AND CONVERT(nvarchar(32),DATABASEPROPERTYEX(DB_NAME(),'Updateability'))=CASE @P4 WHEN 1 THEN N'READ_WRITE' ELSE N'READ_ONLY' END
 AND EXISTS(SELECT 1 FROM sys.dm_exec_sessions s
   WHERE s.session_id=@P1 AND {generation_matches}
    AND s.is_user_process=1 AND s.session_id<>@@SPID AND LOWER(COALESCE(s.program_name,N''))<>N'culprit'
    AND {ESTABLISHED_SESSION_SQL})
BEGIN
 KILL {id};
 SET @signalled=1;
END;
SELECT @signalled AS signalled;"#
    )
}

#[cfg(test)]
mod native_tests;
#[cfg(test)]
mod tests;
