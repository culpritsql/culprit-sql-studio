//! The locks that the blocked sessions of a live view wait for.
use super::list::{LockList, unless_refused};
use crate::activity::reads::visibility::SERVER_STATE;
use crate::changing_modules;
use crate::row::{invalid_data, optional_integer};
use crate::session::{SqlServerSession, rows as query};
use culprit_model::Result;
use culprit_protocol::{
    activity::{ListedLocks, LockWait},
    read_metrics::ReadCost,
};
use std::convert::Infallible;

/// The locks that somebody still waits for.
const LISTED_WAITS: &str = "  INSERT @waits SELECT request_session_id,request_mode,resource_type,resource_database_id,
   resource_associated_entity_id FROM sys.dm_tran_locks WHERE request_status<>N'GRANT' AND request_session_id<>@@SPID
   OPTION(MAXDOP 1);";

/// The lock each waiting task asked for. Objects in other databases are named only for whole-object locks; row and
/// page locks resolve through this database's partitions.
///
/// OBJECT_NAME waits while somebody changes the object, and one of them would then cost every lock of the list. So the
/// names of this database come from sys.objects, and those of others only from objects that nobody is changing.
///
/// The list is read only if somebody waits. A parallel request reports that it waits for its own tasks, and one of those can
/// wait for a lock. A login that sees only its own requests can't tell whether somebody waits, so it asks for the list and is
/// refused.
fn lock_waits_sql() -> String {
    let named = changing_modules::named("w.database_id", "w.entity");
    format!(
        r#"
DECLARE /* culprit */ @waits TABLE(session_id smallint,mode nvarchar(60),resource nvarchar(60),database_id int,entity bigint);
DECLARE @list varchar(10);
IF ({SERVER_STATE})=1 AND NOT EXISTS(SELECT 1 FROM sys.dm_exec_requests WHERE session_id<>@@SPID AND(wait_type LIKE 'LCK[_]M%' OR wait_type LIKE 'CX%'))
 SET @list='read';
ELSE
BEGIN
{listed}
END;
{probe}SELECT /* culprit */ @list AS list,
 (SELECT cpu_time FROM sys.dm_exec_requests WHERE session_id=@@SPID AND request_id=CURRENT_REQUEST_ID()) AS cpu_ms,
 CAST(w.session_id AS varchar(10)) AS session_id,w.mode,w.resource,
 CASE WHEN w.database_id=DB_ID() THEN {name}
  WHEN w.resource='OBJECT' AND {readable}
  THEN OBJECT_SCHEMA_NAME(w.entity,w.database_id)+'.'+OBJECT_NAME(w.entity,w.database_id) END AS object_name,
 i.name AS index_name
FROM(SELECT 1 AS one) answer LEFT JOIN @waits w ON 1=1
LEFT JOIN sys.partitions p ON w.resource IN('KEY','PAGE','RID','HOBT') AND w.database_id=DB_ID() AND p.hobt_id=w.entity
LEFT JOIN sys.indexes i ON i.object_id=p.object_id AND i.index_id=p.index_id
OPTION(MAXDOP 1,LOOP JOIN)"#,
        listed = unless_refused(LISTED_WAITS),
        name = changing_modules::name_in_this_database!(
            "CASE WHEN w.resource='OBJECT' THEN w.entity ELSE p.object_id END"
        ),
        probe = changing_modules::probe_names(
            "SELECT w.database_id,w.entity AS object_id FROM @waits w WHERE w.resource='OBJECT' AND w.database_id<>DB_ID()"
        ),
        readable = changing_modules::readable(&named),
    )
}

pub async fn lock_waits(client: &mut impl SqlServerSession) -> Result<ListedLocks<Infallible>> {
    let rows = query(client, &lock_waits_sql()).await?;
    let first = rows.first().ok_or_else(invalid_data)?;
    LockList::read(first)?.require()?;
    let cpu_ms = optional_integer(first, "cpu_ms")?.and_then(|ms| u64::try_from(ms).ok());
    let cost = ReadCost { statements: 1, cpu_ms, ..Default::default() };
    let mut out: Vec<LockWait<Infallible>> = Vec::new();
    for r in rows {
        // The one row that says that nobody waits.
        let Some(session) = r.str("session_id") else { continue };
        // A parallel request has one waiting task per thread; one lock per session is enough to explain it.
        if out.iter().any(|l| l.session == session) {
            continue;
        }
        out.push(LockWait {
            session,
            mode: r.str("mode"),
            resource: r.str("resource"),
            object: r.str("object_name"),
            index: r.str("index_name"),
            native: None,
        });
    }
    Ok(ListedLocks { waits: out, cost })
}

#[cfg(test)]
mod tests;
