//! Two endpoint snapshots of the same selected requests. The second also proves the source.
//! Who waits for whom comes from the requests and the locks. `sys.dm_os_waiting_tasks` has it in one row, but its work grows
//! about eightfold when the sessions behind one lock double.
use crate::activity::locks::{MssqlObjectLockMode, list::unless_refused};
use crate::activity::reads::held::participants::LOCK_CHECK_COLUMNS;

/// Also those of sessions outside of the cohort, but only on the objects that the cohort waited for. To keep a million locks on
/// other objects wrote 1.3 GB to tempdb and took 14 seconds. The waits are few, so all of them are kept: they show whether
/// somebody waits for something else by now. A spool would write to tempdb what this saves.
const LISTED: &str = "  INSERT @on_objects SELECT l.request_session_id,l.resource_subtype,l.resource_description,l.resource_associated_entity_id,
  l.resource_lock_partition,l.request_mode,l.request_status,l.request_owner_type,l.request_owner_id,l.request_owner_guid,
  CONVERT(varchar(16),l.lock_owner_address,2),l.request_request_id,l.request_exec_context_id
  FROM sys.dm_tran_locks l WHERE l.resource_type=N'OBJECT' AND l.resource_database_id=DB_ID()
  AND(l.request_status<>N'GRANT' OR EXISTS(SELECT 1 FROM @wanted o WHERE o.object_id=l.resource_associated_entity_id))
  OPTION(MAXDOP 1,FORCE ORDER,LOOP JOIN,NO_PERFORMANCE_SPOOL);";

/// What a lock says of itself. The same columns are kept in each list below.
const LOCK: &str = "l.session_id,l.subtype,l.description,l.object_id,l.lock_partition,l.mode,l.status,l.owner_type,l.owner_id,l.owner_guid,
 l.owner_address,l.request_id,l.execution_context_id";
const LOCK_COLUMNS: &str =
    "session_id int,subtype nvarchar(60),description nvarchar(256),object_id bigint,lock_partition int,
 mode nvarchar(60),status nvarchar(60),owner_type nvarchar(60),owner_id bigint,owner_guid uniqueidentifier,
 owner_address varchar(16),request_id int,execution_context_id int";

/// Whether `holder` has the object that `l` waits for, in a mode that isn't known to fit.
fn holds_it(holder: &str) -> String {
    let compatible = MssqlObjectLockMode::compatible_pairs();
    format!(
        "{holder}.session_id<>l.session_id AND {holder}.status=N'GRANT' AND {holder}.object_id=l.object_id
 AND {holder}.subtype=l.subtype AND {holder}.lock_partition=l.lock_partition
 AND NOT EXISTS(SELECT 1 FROM(VALUES{compatible}) fits(requested,granted) WHERE fits.requested=l.mode AND fits.granted={holder}.mode)"
    )
}

pub fn query() -> String {
    snapshot("@P1", "@P2")
}

pub fn settled() -> String {
    crate::local_source::instance_batch::sql(&snapshot("@P2", "@P3"))
}

fn snapshot(targets: &str, limit: &str) -> String {
    TEMPLATE
        .replace("{TARGETS}", targets)
        .replace("{LIMIT}", limit)
        .replace("{CHECK_COLUMNS}", LOCK_CHECK_COLUMNS)
        .replace("{LISTED}", &unless_refused(LISTED))
        .replace("{LOCK_COLUMNS}", LOCK_COLUMNS)
        .replace("{LOCK}", LOCK)
        .replace("{HOLDER_HOLDS_IT}", &holds_it("h"))
        .replace("{EARLIER_HOLDS_IT}", &holds_it("e"))
        .replace("{REPORTED_HOLDS_IT}", &holds_it("b"))
}

// Nothing here may sort or hash. SQL Server reserves query memory for that, at least 1 MB, and in a memory incident the read
// would wait for it behind the victims. So each join is a loop from the few sessions or their locks outwards, a total is
// counted for one session at a time, and the reader puts the rows in order. On SQL Server 2022 four statements had
// reserved up to 1,616 KB each.
//
// SQL Server sorts the outer side of a loop if it expects many rows and an index on the inner side that has their order. A sum
// has no index, so `session_id+0` is compared with one session after the other, however many locks SQL Server expects.
// `FAST 1` asks for the first row soon, and no sort can give that. It works only where the join keeps each row.
const TEMPLATE: &str = r#"
DECLARE /* culprit */ @targets xml=CONVERT(xml,{TARGETS}),@limit int={LIMIT},@lock_at datetime2(7)=SYSUTCDATETIME(),
 @list varchar(10)='refused';
DECLARE @visible bit=CASE WHEN HAS_PERMS_BY_NAME(NULL,NULL,'VIEW SERVER PERFORMANCE STATE')=1 THEN 1 ELSE 0 END;
DECLARE @selected table(ordinal int PRIMARY KEY,session_id smallint,login_time datetime2(7),request_id int);
INSERT @selected SELECT n.value('@ordinal[1]','int'),n.value('@session[1]','smallint'),
 CONVERT(datetime2(7),n.value('@login[1]','varchar(40)'),126),n.value('@request[1]','int')
 FROM @targets.nodes('/activity/row') t(n);
DECLARE @actors table(ordinal int,observed_at varchar(40),checked_session_id smallint,
 checked_session_generation varchar(40),checked_request_id int,checked_request_generation varchar(40),
 checked_sql_handle varchar(128),checked_begin int,checked_end int,checked_database_id smallint,
 checked_wait_type nvarchar(60),checked_wait_resource nvarchar(256),checked_plan_handle varchar(128),
 checked_query_hash varchar(16),checked_plan_hash varchar(16),native_session_id smallint,native_login varchar(40),
 current_requests bigint,request_transaction_id bigint);
DECLARE @entries table(kind varchar(4),payload nvarchar(max));
IF @visible=1
BEGIN
 -- Restrict to the original selected/reached cohort before retaining ALL its current requests across databases.
 DECLARE @requests table(session_id smallint,current_requests bigint,request_id int,start_time datetime,sql_handle varbinary(64),
 statement_start_offset int,statement_end_offset int,database_id smallint,wait_type nvarchar(60),
 wait_resource nvarchar(256),plan_handle varbinary(64),query_hash binary(8),query_plan_hash binary(8),transaction_id bigint);
 -- Only a positively single current request can populate these native locator fields. No MAX selects a MARS sibling.
 INSERT @requests SELECT a.session_id,own.* FROM @selected a CROSS APPLY(SELECT COUNT_BIG(*) AS current_requests,
 CASE WHEN COUNT_BIG(*)=1 THEN MAX(r.request_id) END,CASE WHEN COUNT_BIG(*)=1 THEN MAX(r.start_time) END,
 CASE WHEN COUNT_BIG(*)=1 THEN CONVERT(varbinary(64),MAX(CONVERT(varchar(128),r.sql_handle,2)),2) END,
 CASE WHEN COUNT_BIG(*)=1 THEN MAX(r.statement_start_offset) END,CASE WHEN COUNT_BIG(*)=1 THEN MAX(r.statement_end_offset) END,
 CASE WHEN COUNT_BIG(*)=1 THEN MAX(r.database_id) END,CASE WHEN COUNT_BIG(*)=1 THEN MAX(r.wait_type) END,
 CASE WHEN COUNT_BIG(*)=1 THEN MAX(r.wait_resource) END,
 CASE WHEN COUNT_BIG(*)=1 THEN CONVERT(varbinary(64),MAX(CONVERT(varchar(128),r.plan_handle,2)),2) END,
 CASE WHEN COUNT_BIG(*)=1 THEN CONVERT(binary(8),MAX(CONVERT(varchar(16),r.query_hash,2)),2) END,
 CASE WHEN COUNT_BIG(*)=1 THEN CONVERT(binary(8),MAX(CONVERT(varchar(16),r.query_plan_hash,2)),2) END,
 CASE WHEN COUNT_BIG(*)=1 THEN MAX(r.transaction_id) END
 FROM sys.dm_exec_sessions s JOIN sys.dm_exec_requests r ON r.session_id=s.session_id
 WHERE s.session_id=a.session_id AND CONVERT(datetime2(7),s.login_time)=a.login_time)
 own(current_requests,request_id,start_time,sql_handle,begins,ends,database_id,wait_type,wait_resource,plan_handle,
 query_hash,plan_hash,transaction_id) OPTION(MAXDOP 1,LOOP JOIN);
 INSERT @actors SELECT {CHECK_COLUMNS},s.session_id,
 CONVERT(varchar(40),CAST(s.login_time AS datetime2),126),ISNULL(population.current_requests,0),r.transaction_id
 FROM @selected a LEFT JOIN sys.dm_exec_sessions s ON s.session_id=a.session_id
 LEFT JOIN @requests r ON r.session_id=a.session_id AND r.request_id=a.request_id
 LEFT JOIN @requests population ON population.session_id=s.session_id OPTION(MAXDOP 1,FORCE ORDER,LOOP JOIN);
 -- What the cohort waited for when its requests were read. An index on the numbers would make a sort worth its price.
 DECLARE @wanted table(id int IDENTITY PRIMARY KEY,object_id bigint);
 INSERT @wanted SELECT CASE WHEN n.value('@database[1]','int')=DB_ID() THEN n.value('@id[1]','bigint') END
 FROM @targets.nodes('/activity/object') t(n);
 -- The list is read once, so it also has to say which sessions outside of the cohort hold what the cohort waits for.
 DECLARE @on_objects table({LOCK_COLUMNS});
{LISTED}
 -- By now somebody can wait for nothing, or for something else. The answer is about what is waited for now.
 DECLARE @waited table(id int IDENTITY PRIMARY KEY,object_id bigint,subtype nvarchar(60),lock_partition int);
 INSERT @waited SELECT l.object_id,l.subtype,l.lock_partition FROM @on_objects l JOIN @selected a ON a.session_id+0=l.session_id
 WHERE l.status IN(N'WAIT',N'CONVERT') OPTION(MAXDOP 1,FORCE ORDER,LOOP JOIN);
 DECLARE @near table(id int IDENTITY PRIMARY KEY,{LOCK_COLUMNS});
 INSERT @near SELECT {LOCK}
 FROM(SELECT w.object_id,w.subtype,w.lock_partition FROM @waited w WHERE NOT EXISTS(SELECT 1 FROM @waited e WHERE e.id<w.id
 AND e.object_id=w.object_id AND e.subtype=w.subtype AND e.lock_partition=w.lock_partition)) once
 JOIN @on_objects l ON l.object_id=once.object_id AND l.subtype=once.subtype AND l.lock_partition=once.lock_partition
 OPTION(MAXDOP 1,FORCE ORDER,LOOP JOIN);
 -- The waits come first, and what is left of the room goes to the other locks. TOP bounds what is kept, not the work of SQL Server.
 DECLARE @locks table({LOCK_COLUMNS});
 DECLARE @room int=@limit+1;
 INSERT @locks SELECT TOP(@room) {LOCK}
 FROM @near l JOIN @selected a ON a.session_id+0=l.session_id
 JOIN sys.dm_exec_sessions s ON s.session_id=a.session_id AND CONVERT(datetime2(7),s.login_time)=a.login_time
 WHERE l.status IN(N'WAIT',N'CONVERT') OPTION(MAXDOP 1,FORCE ORDER,LOOP JOIN);
 SET @room-=@@ROWCOUNT;
 INSERT @locks SELECT TOP(@room) {LOCK}
 FROM @near l JOIN @selected a ON a.session_id+0=l.session_id
 JOIN sys.dm_exec_sessions s ON s.session_id=a.session_id AND CONVERT(datetime2(7),s.login_time)=a.login_time
 WHERE l.status NOT IN(N'WAIT',N'CONVERT') OPTION(MAXDOP 1,FORCE ORDER,LOOP JOIN);
 SET @room-=@@ROWCOUNT;
 -- All transactions of the few sessions. One can have more than one row here, and the entry below puts them together.
 DECLARE @transactions table(session_id int,transaction_id bigint,begun_without_offset varchar(40),is_local int);
 INSERT @transactions SELECT st.session_id,st.transaction_id,CONVERT(varchar(40),CAST(at.transaction_begin_time AS datetime2),126),
 CASE WHEN st.is_local=1 AND st.is_user_transaction=1 AND st.is_bound=0 AND st.is_enlisted=0 AND at.transaction_type IN(1,2)
 AND at.transaction_state=2 THEN 1 ELSE 0 END
 FROM @selected a JOIN sys.dm_tran_session_transactions st ON st.session_id=a.session_id
 JOIN sys.dm_tran_active_transactions at ON at.transaction_id=st.transaction_id OPTION(MAXDOP 1,FORCE ORDER,LOOP JOIN);
 INSERT @entries SELECT 'lock',(
 SELECT l.session_id,
 JSON_QUERY((SELECT N'OBJECT' AS resource_type,l.subtype,DB_ID() AS database_id,l.description,
 CONVERT(varchar(20),l.object_id) AS associated_entity_id,l.lock_partition,CONVERT(varchar(40),CAST(o.create_date AS datetime2),126) AS created_without_offset
 FOR JSON PATH,INCLUDE_NULL_VALUES,WITHOUT_ARRAY_WRAPPER)) AS resource,
 CASE WHEN o.object_id IS NOT NULL THEN QUOTENAME(SCHEMA_NAME(o.schema_id))+N'.'+QUOTENAME(o.name) END AS object_label,
 l.mode,l.status,l.owner_type,CONVERT(varchar(20),l.owner_id) AS owner_id,
 CONVERT(varchar(36),l.owner_guid) AS owner_guid,l.owner_address,l.request_id,l.execution_context_id,
 JSON_QUERY(CASE WHEN t.transaction_id IS NOT NULL THEN(SELECT CONVERT(varchar(20),t.transaction_id) AS id,
 t.begun_without_offset,CONVERT(bit,t.is_local) AS active_local_user_transaction FOR JSON PATH,INCLUDE_NULL_VALUES,WITHOUT_ARRAY_WRAPPER) END) AS [transaction]
 FOR JSON PATH,INCLUDE_NULL_VALUES,WITHOUT_ARRAY_WRAPPER)
 FROM @locks l LEFT JOIN sys.objects o ON o.object_id=l.object_id
 OUTER APPLY(SELECT MAX(g.transaction_id) AS transaction_id,MAX(g.begun_without_offset) AS begun_without_offset,
 MIN(g.is_local) AS is_local FROM @transactions g WHERE g.session_id=l.session_id AND g.transaction_id=l.owner_id
 AND l.owner_type=N'TRANSACTION') t OPTION(MAXDOP 1,FORCE ORDER,LOOP JOIN,FAST 1);
 -- A request reports one session that blocks it. The first in the queue waits for everybody who holds the object in a mode that
 -- doesn't fit, and the others wait for the first, which can hold the object already in a weaker mode. A task that isn't the
 -- request's own reports nobody.
 INSERT @entries SELECT TOP(@room) 'task',(
 SELECT CONVERT(varchar(16),t.task_address,2) AS task_address,l.session_id,l.execution_context_id,
 l.owner_address,blocker.session_id AS blocking_session_id,(SELECT CASE WHEN MIN(b.execution_context_id)=MAX(b.execution_context_id)
 THEN MIN(b.execution_context_id) END FROM @near b WHERE b.session_id=blocker.session_id AND b.object_id=l.object_id
 AND b.subtype=l.subtype AND b.lock_partition=l.lock_partition) AS blocker_execution_context_id
 FOR JSON PATH,INCLUDE_NULL_VALUES,WITHOUT_ARRAY_WRAPPER)
 FROM @locks l JOIN sys.dm_os_tasks t ON t.session_id=l.session_id AND t.request_id=l.request_id
 AND t.exec_context_id=l.execution_context_id
 LEFT JOIN sys.dm_exec_requests r ON r.session_id=l.session_id AND r.request_id=l.request_id AND r.task_address=t.task_address
 AND r.blocking_session_id<>0
 OUTER APPLY(SELECT r.blocking_session_id AS session_id WHERE r.blocking_session_id IS NOT NULL
 UNION ALL SELECT h.session_id FROM @near h WHERE {HOLDER_HOLDS_IT}
 AND (r.blocking_session_id IS NULL OR h.session_id<>r.blocking_session_id)
 AND NOT EXISTS(SELECT 1 FROM @near e WHERE e.id<h.id AND e.session_id=h.session_id AND {EARLIER_HOLDS_IT})
 AND (r.blocking_session_id IS NULL OR EXISTS(SELECT 1 FROM @near b WHERE b.session_id=r.blocking_session_id AND {REPORTED_HOLDS_IT})
 AND NOT EXISTS(SELECT 1 FROM @near q WHERE q.session_id=r.blocking_session_id AND q.status<>N'GRANT'
 AND q.object_id=l.object_id AND q.subtype=l.subtype AND q.lock_partition=l.lock_partition))) blocker
 WHERE l.status IN(N'WAIT',N'CONVERT') OPTION(MAXDOP 1,LOOP JOIN);
END;
INSERT @actors(ordinal,observed_at) VALUES(-1,CONVERT(varchar(40),@lock_at,126)+'Z');
SELECT /* culprit */ a.*,@visible AS population_visible,@list AS list,
 CASE WHEN a.ordinal=-1 THEN(SELECT kind,JSON_QUERY(payload) AS data FROM @entries FOR JSON PATH,INCLUDE_NULL_VALUES) END AS lock_payload
 FROM @actors a OPTION(MAXDOP 1);
"#;
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn one_bounded_native_endpoint_materializes_the_cohort_before_aggregation_and_reuses_shared_checks() {
        let sql = query();
        assert!(sql.contains(LOCK_CHECK_COLUMNS));
        assert!(!sql.contains("@at"), "the source proof declares its own clock later in the batch");
        assert!(settled().contains(LOCK_CHECK_COLUMNS));
        assert_eq!(sql.matches("FROM sys.dm_tran_locks").count(), 1);
        assert!(!sql.contains("sys.dm_os_waiting_tasks"));
        assert_eq!(sql.matches("JOIN sys.dm_exec_requests").count(), 2);
        let cohort = sql.find("INSERT @requests SELECT a.session_id,own.* FROM @selected a CROSS APPLY(").unwrap();
        let requests = sql.find("JOIN sys.dm_exec_requests").unwrap();
        assert!(cohort < requests);
        let roster = sql.split("INSERT @requests").nth(1).unwrap().split("INSERT @actors").next().unwrap();
        assert!(
            roster.contains("COUNT_BIG(*) AS current_requests") && roster.contains("WHERE s.session_id=a.session_id")
        );
        assert!(!roster.contains("DB_ID()") && !roster.contains("OVER("));
        for field in [
            "resource_type",
            "resource_subtype",
            "resource_database_id",
            "resource_description",
            "resource_associated_entity_id",
            "resource_lock_partition",
            "transaction_begin_time",
            "st.is_local=1",
            "st.is_user_transaction=1",
            "o.create_date",
        ] {
            assert!(sql.contains(field), "{field}");
        }
        assert!(sql.contains("VIEW SERVER PERFORMANCE STATE"));
        assert!(sql.contains("IF @visible=1"));
        assert_eq!(sql.matches("SELECT /* culprit */ a.*").count(), 1);
        assert!(!sql.contains("sql_text(") && !sql.contains("DBCC") && !sql.contains("sp_executesql"));
    }

    fn statement<'sql>(sql: &'sql str, start: &str) -> &'sql str {
        sql.split_once(start).unwrap_or_else(|| panic!("{start}")).1.split_once(';').unwrap().0
    }

    #[test]
    fn only_locks_on_what_the_cohort_waits_for_are_listed_and_the_waits_come_first() {
        let sql = query();
        let waited = statement(&sql, "INSERT @waited SELECT ");
        assert!(
            waited.contains("JOIN @selected a ON a.session_id+0=l.session_id\n WHERE l.status IN(N'WAIT',N'CONVERT')")
        );
        assert!(statement(&sql, "INSERT @near SELECT ").contains("FROM @waited w"));
        let locks = sql.split("INSERT @locks SELECT TOP(@room) ").skip(1).collect::<Vec<_>>();
        let [waits, others] = &locks[..] else { panic!("{} lists", locks.len()) };
        for (list, status) in
            [(waits, "WHERE l.status IN(N'WAIT',N'CONVERT')"), (others, "WHERE l.status NOT IN(N'WAIT',N'CONVERT')")]
        {
            assert!(list.contains("FROM @near l JOIN @selected a") && list.contains(status), "{list}");
            assert!(list.split_once(';').unwrap().1.trim_start().starts_with("SET @room-=@@ROWCOUNT"));
        }
        assert!(statement(&sql, "INSERT @entries SELECT TOP(@room) 'task',(").contains("FROM @locks l"));
    }

    /// Whatever sorts or hashes waits for query memory in a memory incident. That was measured, and no test without a
    /// server can see the plan. These are the parts of the text that brought a sort back.
    #[test]
    fn nothing_in_the_statement_asks_for_query_memory() {
        let sql = query();
        for sorts in ["ORDER BY", "GROUP BY", "DISTINCT", "OVER("] {
            assert!(!sql.contains(sorts), "{sorts}");
        }
        assert_eq!(sql.matches("UNION").count(), sql.matches("UNION ALL").count());
        let from_a_table = [" JOIN ", " APPLY(", "FROM sys.dm_tran_locks"];
        let joins = sql.split(';').filter(|statement| from_a_table.iter().any(|part| statement.contains(part)));
        for statement in joins {
            let hints = statement.rsplit_once("OPTION(").unwrap_or_else(|| panic!("{statement}")).1;
            assert!(hints.contains("LOOP JOIN") && hints.contains("MAXDOP 1"), "{statement}");
        }
        assert!(
            !sql.contains("a.session_id=l.session_id"),
            "an index on the sessions would make a sort worth its price"
        );
    }

    /// Whoever holds the object counts, also outside of the cohort. Otherwise the list of blockers would look complete.
    #[test]
    fn the_first_in_the_queue_waits_for_every_holder_that_does_not_fit_and_the_others_for_the_first() {
        let sql = query();
        let tasks = sql.split_once("'task',(").unwrap().1;
        assert!(tasks.contains(
            "OUTER APPLY(SELECT r.blocking_session_id AS session_id WHERE r.blocking_session_id IS NOT NULL"
        ));
        let fits = format!("(VALUES{}) fits(requested,granted)", MssqlObjectLockMode::compatible_pairs());
        // The holder, the same one in an earlier row, and the session that the request itself reports.
        for holder in ["h", "e", "b"] {
            let holds = holds_it(holder);
            assert!(holds.starts_with(&format!(
                "{holder}.session_id<>l.session_id AND {holder}.status=N'GRANT' AND {holder}.object_id=l.object_id"
            )));
            assert!(holds.contains(&fits));
            assert!(holds.ends_with(&format!("fits.requested=l.mode AND fits.granted={holder}.mode)")));
            assert_eq!(tasks.matches(&holds).count(), 1, "{holder}");
        }
        assert!(
            tasks.contains("AND NOT EXISTS(SELECT 1 FROM @near e WHERE e.id<h.id AND e.session_id=h.session_id AND")
        );
        assert!(tasks.contains("(r.blocking_session_id IS NULL OR EXISTS(SELECT 1 FROM @near b WHERE b.session_id=r.blocking_session_id AND"));
        assert!(tasks.contains(
            "AND NOT EXISTS(SELECT 1 FROM @near q WHERE q.session_id=r.blocking_session_id AND q.status<>N'GRANT'"
        ));
        let near = statement(&sql, "INSERT @near SELECT ");
        assert!(!near.contains("@selected") && !near.contains("WHERE l."), "every session and every lock: {near}");
        let held =
            statement(&sql, "INSERT @on_objects SELECT ").split_once("FROM sys.dm_tran_locks l WHERE ").unwrap().1;
        assert_eq!(
            held.split_whitespace().collect::<Vec<_>>().join(" "),
            "l.resource_type=N'OBJECT' AND l.resource_database_id=DB_ID() AND(l.request_status<>N'GRANT' OR \
             EXISTS(SELECT 1 FROM @wanted o WHERE o.object_id=l.resource_associated_entity_id)) \
             OPTION(MAXDOP 1,FORCE ORDER,LOOP JOIN,NO_PERFORMANCE_SPOOL)",
            "whoever holds one of these objects, and nothing else that they hold"
        );
    }
}
