//! Fixed projections omit Agent commands, history messages, descriptions, credentials and output paths.
use crate::agent_jobs::{MssqlAgentJobsMetadata, MssqlAgentObject};

/// The Agent keeps a thousand records unless somebody lets it keep more, and then there can be millions. Their time has no
/// index, but their numbers have one. So the read looks only through the newest ones.
/// https://learn.microsoft.com/en-us/sql/relational-databases/system-stored-procedures/sp-set-sqlagent-properties-transact-sql
const NEWEST_RECORDS: u32 = 10_000;
/// How many rows a list has, also if the read takes only the first ones.
pub const ALL_ROWS: &str = "all_rows";

/// How each job ended last, its last failure and the record before that. An answer without room for all jobs keeps those
/// that have failed.
///
/// A sort of these lists would wait for query memory on a server that has none left. So each of them goes into a small
/// table with a key, and comes out in the order of that. Planned for one row, the server fills those tables without a sort.
fn last_ends() -> String {
    format!(
        "DECLARE /* culprit */ @records bigint={NEWEST_RECORDS},@every bigint=9223372036854775807;
DECLARE @newest table(job_id uniqueidentifier,instance_id int,step_id int,run_status int,PRIMARY KEY(job_id,instance_id));
INSERT @newest SELECT TOP(@records) job_id,instance_id,step_id,run_status FROM msdb.dbo.sysjobhistory ORDER BY instance_id DESC
 OPTION(MAXDOP 1,OPTIMIZE FOR(@records=1));
DECLARE @end table(job_id uniqueidentifier PRIMARY KEY,last_end int,last_failure int,before_failure int);
INSERT @end SELECT n.job_id,n.last_end,n.last_failure,
 (SELECT TOP(1) b.instance_id FROM @newest b WHERE b.job_id=n.job_id AND b.instance_id<n.last_failure ORDER BY b.instance_id DESC)
 FROM (SELECT job_id,MAX(instance_id) AS last_end,MAX(CASE WHEN run_status=0 THEN instance_id ELSE 0 END) AS last_failure
  FROM @newest WHERE step_id=0 GROUP BY job_id) n OPTION(MAXDOP 1,ORDER GROUP,LOOP JOIN);\n"
    )
}

/// The rows of one list in the order in which they count: those of a job whose last run failed, then those of one that
/// failed before, then all others.
fn failed_first(list: &str, key: &str, columns: &str) -> String {
    let names = key.replace("j.", "");
    format!(
        "{}DECLARE @first table(place tinyint,last_failure int,{columns},PRIMARY KEY(place,last_failure DESC,{names}));
INSERT @first SELECT TOP(@every) CASE WHEN f.last_failure=f.last_end THEN 0 WHEN f.last_failure>0 THEN 1 ELSE 2 END,
 ISNULL(f.last_failure,-1),{key} FROM {list} j LEFT JOIN @end f ON f.job_id=j.job_id OPTION(MAXDOP 1,LOOP JOIN,OPTIMIZE FOR(@every=1));\n",
        last_ends()
    )
}
const IN_THAT_ORDER: &str = "f.place,f.last_failure DESC,f.job_id";

/// Without the right to read the history, nobody knows which job has failed.
pub fn jobs(activity: bool, history: bool) -> String {
    let columns = if activity {
        r#"a.session_id AS activity_session_id,
 CONVERT(varchar(23),a.run_requested_date,126) AS requested_without_offset,
 CONVERT(nvarchar(128),a.run_requested_source) AS request_source,
 CONVERT(varchar(23),a.queued_date,126) AS queued_without_offset,
 CONVERT(varchar(23),a.start_execution_date,126) AS started_without_offset,
 CONVERT(varchar(23),a.stop_execution_date,126) AS stopped_without_offset,
 a.last_executed_step_id,
 CONVERT(varchar(23),a.last_executed_step_date,126) AS last_step_without_offset,
 CONVERT(varchar(23),a.next_scheduled_run_date,126) AS next_scheduled_without_offset"#
    } else {
        r#"CAST(NULL AS int) AS activity_session_id,
 CAST(NULL AS varchar(23)) AS requested_without_offset,CAST(NULL AS nvarchar(128)) AS request_source,
 CAST(NULL AS varchar(23)) AS queued_without_offset,CAST(NULL AS varchar(23)) AS started_without_offset,
 CAST(NULL AS varchar(23)) AS stopped_without_offset,CAST(NULL AS int) AS last_executed_step_id,
 CAST(NULL AS varchar(23)) AS last_step_without_offset,CAST(NULL AS varchar(23)) AS next_scheduled_without_offset"#
    };
    let join =
        if activity { "LEFT JOIN msdb.dbo.sysjobactivity a ON a.job_id=j.job_id AND a.session_id=@P2" } else { "" };
    let (first, from, order) = if history {
        let first = failed_first("msdb.dbo.sysjobs", "j.job_id", "job_id uniqueidentifier");
        (first, "@first f JOIN msdb.dbo.sysjobs j ON j.job_id=f.job_id", IN_THAT_ORDER)
    } else {
        (String::new(), "msdb.dbo.sysjobs j", "j.job_id")
    };
    format!(
        r#"{first}SELECT TOP (@P1) /* culprit */ CONVERT(varchar(40),SYSUTCDATETIME(),127)+'Z' AS observed_at,
 j.job_id,j.name,j.enabled,j.start_step_id,j.version_number,
 CONVERT(varchar(23),j.date_created,126) AS created_without_offset,
 CONVERT(varchar(23),j.date_modified,126) AS modified_without_offset,{columns},
 (SELECT COUNT(*) FROM msdb.dbo.sysjobs) AS {ALL_ROWS}
 FROM {from} {join} ORDER BY {order} OPTION(MAXDOP 1,FORCE ORDER,LOOP JOIN)"#
    )
}
pub fn steps(history: bool) -> String {
    let (first, from, order) = if history {
        let columns = "job_id uniqueidentifier,step_id int";
        let first = failed_first("msdb.dbo.sysjobsteps", "j.job_id,j.step_id", columns);
        (first, "@first f JOIN msdb.dbo.sysjobsteps j ON j.job_id=f.job_id AND j.step_id=f.step_id", IN_THAT_ORDER)
    } else {
        (String::new(), "msdb.dbo.sysjobsteps j", "j.job_id")
    };
    format!(
        r#"{first}SELECT TOP (@P1) /* culprit */
 CONVERT(varchar(40),SYSUTCDATETIME(),127)+'Z' AS observed_at,
 j.job_id,j.step_id,j.step_name,j.subsystem,j.database_name,
 (SELECT COUNT(*) FROM msdb.dbo.sysjobsteps) AS {ALL_ROWS}
 FROM {from} ORDER BY {order},j.step_id OPTION(MAXDOP 1,FORCE ORDER,LOOP JOIN)"#
    )
}

/// First the last failure of each job with the step before it, then how each job ended last, which can end an incident,
/// then the other failures, then the newest records. If all of the newest records were looked through, nobody knows how
/// many more there are. The server puts only numbers into order, and reads the texts of the records that it keeps.
pub fn history() -> String {
    format!(
        r#"{}DECLARE @first table(place tinyint,run int,instance_id int,PRIMARY KEY(place,run DESC,instance_id DESC));
INSERT @first SELECT TOP(@every) CASE WHEN n.instance_id IN (f.last_failure,f.before_failure) THEN 0 WHEN n.instance_id=f.last_end THEN 1
 WHEN n.step_id=0 AND n.run_status=0 THEN 2 ELSE 3 END,
 CASE WHEN n.instance_id=f.before_failure THEN f.last_failure ELSE n.instance_id END,n.instance_id
 FROM @newest n LEFT JOIN @end f ON f.job_id=n.job_id OPTION(MAXDOP 1,LOOP JOIN,OPTIMIZE FOR(@every=1));
SELECT TOP (@P1) /* culprit */
 CONVERT(varchar(40),SYSUTCDATETIME(),127)+'Z' AS observed_at,
 h.instance_id,h.job_id,h.step_id,h.step_name,h.run_status,h.run_date,h.run_time,h.run_duration,
 h.sql_message_id,h.sql_severity,h.retries_attempted,h.server,
 (SELECT TOP(1) b.instance_id FROM @newest b WHERE b.job_id=h.job_id AND b.instance_id<h.instance_id ORDER BY b.instance_id DESC) AS record_before,
 (SELECT NULLIF(COUNT(*),{NEWEST_RECORDS}) FROM @newest) AS {ALL_ROWS}
 FROM @first f JOIN msdb.dbo.sysjobhistory h ON h.instance_id=f.instance_id
 ORDER BY f.place,f.run DESC,f.instance_id DESC OPTION(MAXDOP 1,FORCE ORDER,LOOP JOIN)"#,
        last_ends()
    )
}
pub fn context(metadata: &MssqlAgentJobsMetadata) -> String {
    context_with(metadata.available(MssqlAgentObject::Sessions), metadata.available(MssqlAgentObject::Services))
}

fn context_with(sessions: bool, services: bool) -> String {
    let session = if sessions {
        r#"OUTER APPLY (SELECT TOP (1) session_id,
 CONVERT(varchar(23),agent_start_date,126) AS started_without_offset
 FROM msdb.dbo.syssessions ORDER BY session_id DESC) s"#
    } else {
        ""
    };
    let services = if services {
        r#"OUTER APPLY (
 SELECT TOP (3) servicename,status,CONVERT(varchar(48),last_startup_time,127) AS started_with_offset
 FROM sys.dm_server_services WHERE servicename LIKE N'SQL Server Agent (%') v"#
    } else {
        ""
    };
    let session_columns = if session.is_empty() {
        "CAST(NULL AS int) AS session_id,CAST(NULL AS varchar(23)) AS agent_started_without_offset"
    } else {
        "s.session_id,s.started_without_offset AS agent_started_without_offset"
    };
    let service_columns = if services.is_empty() {
        "CAST(NULL AS nvarchar(256)) AS servicename,CAST(NULL AS int) AS service_status,CAST(NULL AS varchar(48)) AS started_with_offset"
    } else {
        "v.servicename,v.status AS service_status,v.started_with_offset"
    };
    format!(
        "/* culprit */ DECLARE @observed_at datetime2(7)=SYSUTCDATETIME(); SELECT /* culprit */ CONVERT(varchar(40),@observed_at,127)+'Z' AS observed_at,{session_columns},{service_columns} FROM (VALUES(1)) base(only_row) {session} {services} OPTION(MAXDOP 1)"
    )
}

/// The service list needs a permission that the job tables don't, so either can be there without the other.
pub(crate) fn templates() -> Vec<String> {
    let either = [false, true];
    let mut statements: Vec<_> =
        either.iter().flat_map(|&activity| either.map(|known| jobs(activity, known))).collect();
    statements.extend(either.map(steps));
    statements.push(history());
    statements.extend(
        [(true, false), (false, true), (true, true)].map(|(sessions, services)| context_with(sessions, services)),
    );
    statements
}
