//! The documented DB STARTUP/parallel-redo request row links only a native blocker session, not acquiring SQL.
use super::*;
use crate::replication::recovery::{MssqlRecoveryEndpoint, MssqlRedoRequest};
use crate::row::{decode_row, integer, optional_count, optional_counter, optional_text, text};
use crate::session::ReadError;
use crate::sql_parameter::SqlParameter;
use culprit_model::time::canonical_time;
use culprit_model::{NativeActivityIdentity, coverage::HiddenRows};
use culprit_protocol::MAX_BLOCKING_PARTICIPANTS;
/// `None` if the database is no secondary, so that nothing is replayed there.
pub async fn read<R: SqlServerSession>(
    reader: &mut R,
    (owner, database): (&Context, u32),
    original: &NativeActivityIdentity,
    limit: usize,
    unread: &mut Vec<String>,
    hidden: &mut Option<HiddenRows>,
) -> Result<Option<Box<MssqlRecoveryEndpoint>>> {
    let secondary = Box::pin(crate::replication::reads::local_secondary(reader, owner, database)).await?;
    let Some((replica, replica_at, names)) = secondary else { return Ok(None) };
    *hidden = hidden.or(names);
    let limit = limit.min(MAX_BLOCKING_PARTICIPANTS as usize);
    if limit == 0 {
        return Err(CollectionStop::RowLimit.error());
    }
    let session =
        original.id.parse::<i32>().ok().filter(|id| *id > 0 && *id <= i16::MAX as i32).ok_or_else(invalid_data)?;
    let login = crate::sql_time::native_time(&original.generation)?;
    let rows = reader
        .query(
            SQL,
            vec![
                SqlParameter::Integer(i64::from(database)),
                SqlParameter::Integer(i64::from(session)),
                SqlParameter::Text(login),
                SqlParameter::Integer((limit + 1) as i64),
            ],
            limit + 1,
        )
        .await
        .map_err(ReadError::into_error)?;
    if rows.is_empty() || rows.len() > limit + 1 {
        return Err(invalid_data());
    }
    let mut observed_at = None;
    let mut requests = Vec::new();
    for row in rows {
        let at = canonical_time(&text(&row, "observed_at")?)?;
        if observed_at.as_ref().is_some_and(|previous| previous != &at)
            || integer(&row, "selected_database_id")? != i64::from(database)
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        crate::plan_cache::reads::cached_statements::acquisition_frame::require_role(&row, Some(false))?;
        observed_at = Some(at);
        let Some(session_id) = optional_counter(&row, "redo_session_id")? else {
            if requests.is_empty() { continue } else { return Err(invalid_data()) }
        };
        let number = |name| crate::row::code::<u32>(&row, name);
        let reader_session =
            match (optional_counter(&row, "reader_session_id")?, optional_text(&row, "reader_generation")?) {
                (Some(id), Some(generation)) => {
                    Some(NativeActivityIdentity { id, generation: crate::sql_time::native_time(&generation)? })
                }
                (None, None) => None,
                _ => return Err(invalid_data()),
            };
        let (wait_ms, missing) = decode_row(&row, |row| optional_count(row, "redo_wait_ms"))?;
        if requests.len() < limit {
            unread.extend(missing);
        }
        requests.push(MssqlRedoRequest {
            session_id: session_id.parse().map_err(|_| invalid_data())?,
            request_id: number("redo_request_id")?,
            session_generation_without_offset: crate::sql_time::native_time(&text(&row, "redo_generation")?)?,
            started_without_offset: optional_text(&row, "redo_started")?
                .map(|value| crate::sql_time::native_time(&value))
                .transpose()?,
            command: text(&row, "redo_command")?,
            wait_type: optional_text(&row, "redo_wait_type")?,
            wait_ms: wait_ms.map(|value| value.get().to_string()),
            wait_resource: optional_text(&row, "redo_wait_resource")?,
            blocking_session_id: crate::row::optional_code(&row, "redo_blocker")?,
            reader_session,
        });
    }
    let limited = requests.len() > limit;
    requests.truncate(limit);
    let point = Box::new(MssqlRecoveryEndpoint {
        observed_at: observed_at.ok_or_else(invalid_data)?,
        replica_observed_at: replica_at,
        database_id: database,
        replica: Box::new(replica),
        requests,
        requests_limited: limited,
    });
    if !point.is_valid() {
        return Err(invalid_data());
    }
    Ok(Some(point))
}
pub(crate) const SQL: &str = r#"DECLARE /* culprit */ @at datetime2=SYSUTCDATETIME();
SELECT /* culprit */ selected.database_id AS selected_database_id,CONVERT(nvarchar(60),DATABASEPROPERTYEX(DB_NAME(selected.database_id),N'Updateability')) AS updateability,
 CONVERT(varchar(40),@at,126)+'Z' AS observed_at,r.session_id AS redo_session_id,r.request_id AS redo_request_id,
 CONVERT(varchar(40),CAST(r.start_time AS datetime2),126) AS redo_started,r.redo_generation,r.command AS redo_command,
 r.wait_type AS redo_wait_type,r.wait_time AS redo_wait_ms,r.wait_resource AS redo_wait_resource,r.blocking_session_id AS redo_blocker,
 reader.session_id AS reader_session_id,CONVERT(varchar(40),CAST(reader.login_time AS datetime2),126) AS reader_generation
FROM (SELECT @P1 AS database_id) selected
OUTER APPLY(SELECT TOP(@P4) native.*,CONVERT(varchar(40),CAST(s.login_time AS datetime2),126) AS redo_generation FROM sys.dm_exec_requests native JOIN sys.dm_exec_sessions s ON s.session_id=native.session_id
 WHERE native.database_id=selected.database_id AND s.is_user_process=0
 AND native.command IN(N'DB STARTUP',N'PARALLEL REDO TASK',N'PARALLEL REDO HELP TASK') ORDER BY native.session_id,native.request_id) r
LEFT JOIN sys.dm_exec_sessions reader ON reader.session_id=r.blocking_session_id AND reader.session_id=@P2
 AND CAST(reader.login_time AS datetime2)=CAST(@P3 AS datetime2)
OPTION(MAXDOP 1,LOOP JOIN)"#;
