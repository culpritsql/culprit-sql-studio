//! One look at the current request of each head, its transaction and its locks on the resource that others wait for.
use super::MAX_LOCK_HEADS;
use crate::activity::locks::list::unless_refused;
use crate::activity::reads::visibility::{MISSING_RIGHT_ERRORS, SERVER_STATE};
use crate::sql_parameter::SqlParameter::{self, NullInteger, NullText};

pub fn query() -> String {
    TEMPLATE
        .replace("{HEADS}", &heads())
        .replace("{LISTED}", &unless_refused(LISTED))
        .replace("{SERVER_STATE}", SERVER_STATE)
        .replace("{MISSING_RIGHT_ERRORS}", MISSING_RIGHT_ERRORS)
        .replace("{NO_ACCESS_TO_DATABASE}", NO_ACCESS_TO_DATABASE)
}

/// The columns of @head: what each makes of its parameter, and the parameter of a head that isn't there.
pub(super) const HEAD: [(&str, &str, SqlParameter); 18] = [
    ("session_id", "{}", NullInteger),
    ("ordinal", "{}", NullInteger),
    ("login_time", "CONVERT(datetime2(7),{},126)", NullText),
    ("request_id", "{}", NullInteger),
    ("transaction_id", "{}", NullInteger),
    ("handle", "CONVERT(varbinary(64),{},2)", NullText),
    ("begins", "{}", NullInteger),
    ("ends", "{}", NullInteger),
    ("module_database", "{}", NullInteger),
    ("module_id", "{}", NullInteger),
    ("kind", "{}", NullText),
    ("database_id", "{}", NullInteger),
    ("entity_id", "{}", NullInteger),
    ("partition_id", "{}", NullInteger),
    ("description", "{}", NullText),
    ("wait_type", "{}", NullText),
    ("waits_for", "{}", NullText),
    ("last_started", "CONVERT(datetime2(7),{},126)", NullText),
];

/// Reads the parameters as rows of @head. There is always room for as many heads as one read asks
/// about, so the text and its plan are the same for one head and for twelve.
fn heads() -> String {
    let parameter = |row: usize, column: usize| format!("@P{}", 1 + row * HEAD.len() + column);
    let row = |row| format!("({})", (0..HEAD.len()).map(|column| parameter(row, column)).collect::<Vec<_>>().join(","));
    let rows = (0..MAX_LOCK_HEADS).map(row).collect::<Vec<_>>().join(",\n  ");
    let values = HEAD.iter().map(|(name, read, _)| read.replace("{}", &format!("v.{name}"))).collect::<Vec<_>>();
    let names = HEAD.iter().map(|(name, ..)| *name).collect::<Vec<_>>();
    format!("SELECT {}\n FROM(VALUES{rows}) v({})\n WHERE v.session_id IS NOT NULL", values.join(","), names.join(","))
}

/// The login isn't let into a database. Azure SQL Database can answer sys.dm_exec_input_buffer with an error about
/// `master`, although the login may read everything else here.
const NO_ACCESS_TO_DATABASE: &str = "916";

/// The locks of all heads. The hints keep the list on the outer side. SQL Server would sort it first, to find each lock's
/// session in the order of its key in @head. It can't use that key for a sum, and it compares the few heads one by one.
const LISTED: &str =
    "  INSERT @lock SELECT h.session_id,l.request_mode,l.request_status,l.request_owner_type,l.request_owner_id
   FROM sys.dm_tran_locks l JOIN @head h ON h.session_id+0=l.request_session_id
   AND l.resource_type=h.kind AND l.resource_database_id=h.database_id AND l.resource_description=h.description
   AND (h.entity_id IS NULL OR l.resource_associated_entity_id=h.entity_id)
   AND (h.partition_id IS NULL OR l.resource_lock_partition=h.partition_id) OPTION(FORCE ORDER,LOOP JOIN,MAXDOP 1);";

// A refused view costs only its own answer. On SQL Server, sys.dm_exec_cursors refuses nothing: it returns no rows, as for a
// session without a cursor. `all_visible` tells the two apart. Microsoft's page wants a right on the server and says nothing
// about Azure SQL Database. In an elastic pool the list of locks is refused, so this view is asked there, and may be refused too.
//
// The views change while this runs. What they say is about the transaction, and the request must have the same
// transaction and the same statement before the first of them and after the last. An idle session must not have begun
// another request.
//
// SQL Server rounds both times of an idle head to 3 milliseconds. A transaction that began one request earlier often
// has the same time as the last request, and never a later one.
//
// SQL Server knows no row counts for its own views. For the transactions of 12 heads it chose hash joins over whole
// catalog tables, 88 milliseconds of CPU instead of 2. LOOP JOIN keeps it from that.
//
// On Azure SQL Database only the owner of the database sees how the request of another session was started. Others can
// get an error there, and no right that only reads changes that. So the statement asks whether the login has CONTROL, and
// goes on without this part if it hasn't. Culprit never tells anybody to grant CONTROL. An error costs only this part too.
// https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-views/sys-dm-exec-input-buffer-transact-sql
//
// The text of a parameterized statement begins with its parameters. SQL Server also writes such texts itself, and then
// the names are digits. sys.dm_exec_procedure_stats shows that something is a procedure to a login that can't see it in
// the catalog. Triggers, functions and natively compiled code aren't there under the handle of a plan. In an elastic pool
// the view belongs to the whole server, and most logins are refused.
//
// Nothing here may sort or hash. SQL Server reserves query memory for that, at least 1 MB, and in a memory incident the
// read would wait for it behind the victims. So each head comes in parameters: SQL Server doesn't know how few rows an
// XML text has. Each join is a loop from the heads outwards, a function gives one row, and the reader finds each head by
// its ordinal. On SQL Server 2022 five statements had reserved up to 1,056 KB each, and none does in this form.
//
// Both catalog views run READ UNCOMMITTED, like every read. They then don't wait for somebody who alters the procedure.
const TEMPLATE: &str = r#"
DECLARE /* culprit */ @clr int,@list varchar(10);
DECLARE @head table(session_id smallint PRIMARY KEY,ordinal int,login_time datetime2(7),request_id int,
 transaction_id bigint,handle varbinary(64),begins int,ends int,module_database int,module_id int,
 kind nvarchar(60),database_id int,entity_id bigint,partition_id int,description nvarchar(256),
 wait_type nvarchar(60),waits_for nvarchar(256),last_started datetime2(7));
INSERT @head {HEADS};
DECLARE @request table(session_id smallint PRIMARY KEY,command nvarchar(32),nest_level int,plan_handle varbinary(64));
INSERT @request SELECT h.session_id,r.command,r.nest_level,r.plan_handle FROM @head h
 JOIN sys.dm_exec_sessions s ON s.session_id=h.session_id AND CONVERT(datetime2(7),s.login_time)=h.login_time
 JOIN sys.dm_exec_requests r ON r.session_id=h.session_id AND r.request_id=h.request_id
 AND r.transaction_id=h.transaction_id AND r.sql_handle=h.handle
 AND r.statement_start_offset=h.begins AND r.statement_end_offset=h.ends OPTION(MAXDOP 1,FORCE ORDER,LOOP JOIN);
SELECT @clr=CONVERT(int,value_in_use) FROM sys.configurations WHERE name=N'clr enabled';
DECLARE @lock table(session_id smallint,mode nvarchar(60),status nvarchar(60),owner nvarchar(60),owner_id bigint);
{LISTED}
DECLARE @cursor table(session_id smallint PRIMARY KEY,cursors int);
IF @list<>'read'
BEGIN TRY
 INSERT @cursor SELECT h.session_id,(SELECT COUNT(*) FROM sys.dm_exec_cursors(h.session_id)) FROM @head h OPTION(MAXDOP 1);
END TRY
BEGIN CATCH
 IF ERROR_NUMBER() NOT IN({MISSING_RIGHT_ERRORS}) THROW;
END CATCH;
DECLARE @fact table(session_id smallint PRIMARY KEY,requests int,transaction_name nvarchar(32),transaction_type int,
 opened_by_user bit,enlisted bit,bound bit,module_type varchar(2),native bit,event_type nvarchar(256),sent_as_such bit,
 named_parameters bit, connections int,began_in_last_request bit);
BEGIN TRY
 INSERT @fact(session_id,requests,transaction_name,transaction_type,opened_by_user,enlisted,bound,module_type,native,
  connections,began_in_last_request)
  SELECT h.session_id,(SELECT COUNT(*) FROM sys.dm_exec_requests o WHERE o.session_id=h.session_id),
  t.name,t.transaction_type,s.is_user_transaction,s.is_enlisted,s.is_bound,RTRIM(o.type),m.uses_native_compilation,
  CASE WHEN h.last_started IS NOT NULL THEN
  (SELECT COUNT(*) FROM sys.dm_exec_connections c WHERE c.session_id=h.session_id) END,
  CASE WHEN CONVERT(datetime2(7),t.transaction_begin_time)>h.last_started THEN 1
  WHEN t.transaction_begin_time IS NOT NULL AND h.last_started IS NOT NULL THEN 0 END
  FROM @head h
  LEFT JOIN sys.dm_tran_active_transactions t ON t.transaction_id=h.transaction_id
  LEFT JOIN sys.dm_tran_session_transactions s ON s.session_id=h.session_id AND s.transaction_id=h.transaction_id
  LEFT JOIN sys.objects o ON o.object_id=h.module_id AND h.module_database=DB_ID()
  LEFT JOIN sys.sql_modules m ON m.object_id=o.object_id OPTION(MAXDOP 1,LOOP JOIN);
END TRY
BEGIN CATCH
 IF ERROR_NUMBER() NOT IN({MISSING_RIGHT_ERRORS}) THROW;
END CATCH;
BEGIN TRY
 UPDATE f SET named_parameters=CASE WHEN x.text LIKE N'(@[^0-9]%' THEN 1 WHEN x.text IS NOT NULL THEN 0 END
  FROM @fact f JOIN @head h ON h.session_id=f.session_id JOIN @request r ON r.session_id=f.session_id
  CROSS APPLY (SELECT TOP(1) q.text FROM sys.dm_exec_sql_text(CASE WHEN r.nest_level=2 AND h.handle<0x03 THEN h.handle END) q) x
  OPTION(MAXDOP 1,LOOP JOIN);
END TRY
BEGIN CATCH
 IF ERROR_NUMBER() NOT IN({MISSING_RIGHT_ERRORS}) THROW;
END CATCH;
BEGIN TRY
 UPDATE f SET module_type=p.type,native=0
  FROM @fact f JOIN @head h ON h.session_id=f.session_id JOIN @request r ON r.session_id=f.session_id
  CROSS APPLY (SELECT TOP(1) RTRIM(s.type) COLLATE DATABASE_DEFAULT AS type FROM sys.dm_exec_procedure_stats s
   WHERE s.plan_handle=r.plan_handle AND s.plan_handle>0x05 AND s.object_id=h.module_id) p
  WHERE f.module_type IS NULL OPTION(MAXDOP 1,LOOP JOIN);
END TRY
BEGIN CATCH
 IF ERROR_NUMBER() NOT IN({MISSING_RIGHT_ERRORS}) THROW;
END CATCH;
DECLARE @azure bit=CASE WHEN CAST(SERVERPROPERTY('EngineEdition') AS int)=5 THEN 1 ELSE 0 END,@started varchar(10)='not-asked';
IF @azure=0 OR HAS_PERMS_BY_NAME(QUOTENAME(DB_NAME()),'DATABASE','CONTROL')=1
BEGIN TRY
 UPDATE f SET event_type=b.event_type,sent_as_such=CASE WHEN x.text IS NOT NULL AND b.event_info IS NOT NULL THEN
  CASE WHEN CONVERT(varbinary(max),x.text)=CONVERT(varbinary(max),b.event_info) THEN 1 ELSE 0 END END
  FROM @fact f JOIN @head h ON h.session_id=f.session_id JOIN @request r ON r.session_id=f.session_id
  OUTER APPLY (SELECT TOP(1) i.event_type,i.event_info FROM sys.dm_exec_input_buffer(h.session_id,h.request_id) i) b
  OUTER APPLY (SELECT TOP(1) q.text FROM sys.dm_exec_sql_text(CASE WHEN r.nest_level>0 AND h.handle<0x03 THEN h.handle END) q) x
  OPTION(MAXDOP 1,LOOP JOIN);
 SET @started='shown';
END TRY
BEGIN CATCH
 IF ERROR_NUMBER() NOT IN({MISSING_RIGHT_ERRORS},{NO_ACCESS_TO_DATABASE}) THROW;
 SET @started='refused';
END CATCH;
SELECT /* culprit */ h.ordinal,CONVERT(varchar(40),SYSUTCDATETIME(),126)+'Z' AS read_at,@list AS list,CONVERT(bit,{SERVER_STATE}) AS all_visible,
 @clr AS clr_enabled,@started AS started,CONVERT(bit,1-@azure) AS has_service_broker,
 CONVERT(bit,CASE WHEN EXISTS(SELECT 1 FROM sys.dm_exec_requests e WHERE e.session_id=h.session_id
 AND e.request_id=h.request_id AND e.transaction_id=h.transaction_id AND e.sql_handle=h.handle
 AND e.statement_start_offset=h.begins AND e.statement_end_offset=h.ends) THEN 1 ELSE 0 END) AS still_runs,
 CONVERT(bit,CASE WHEN EXISTS(SELECT 1 FROM sys.dm_exec_sessions s WHERE s.session_id=h.session_id
 AND CONVERT(datetime2(7),s.login_time)=h.login_time
 AND CONVERT(datetime2(7),s.last_request_start_time)=h.last_started)
 AND NOT EXISTS(SELECT 1 FROM sys.dm_exec_requests e WHERE e.session_id=h.session_id) THEN 1 ELSE 0 END) AS still_idle,
 CONVERT(bit,CASE WHEN EXISTS(SELECT 1 FROM sys.dm_exec_requests w WHERE w.blocking_session_id=h.session_id
 AND w.wait_type=h.wait_type AND RTRIM(w.wait_resource)=h.waits_for) THEN 1 ELSE 0 END) AS named_as_blocker,
 r.command,r.nest_level,f.requests,f.transaction_name,f.transaction_type,f.opened_by_user,f.enlisted,f.bound,
 f.module_type,f.native,f.event_type,f.sent_as_such,f.named_parameters,f.connections,f.began_in_last_request,c.cursors,
 (SELECT l.mode,l.status,l.owner,CONVERT(varchar(20),l.owner_id) AS owner_id FROM @lock l
 WHERE l.session_id=h.session_id FOR JSON PATH) AS locks
 FROM @head h LEFT JOIN @request r ON r.session_id=h.session_id LEFT JOIN @fact f ON f.session_id=h.session_id
 LEFT JOIN @cursor c ON c.session_id=h.session_id OPTION(MAXDOP 1,LOOP JOIN);
"#;
