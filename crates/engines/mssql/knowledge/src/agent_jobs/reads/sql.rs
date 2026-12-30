//! Fixed projections omit Agent commands, history messages, descriptions, credentials and output paths.
use crate::agent_jobs::{MssqlAgentJobsMetadata, MssqlAgentObject};

/// The Agent keeps a thousand records unless somebody lets it keep more, and then there can be millions. Their time has no
/// index, but their numbers have one. So the read looks only through the newest ones.
/// https://learn.microsoft.com/en-us/sql/relational-databases/system-stored-procedures/sp-set-sqlagent-properties-transact-sql
const NEWEST_RECORDS: u32 = 10_000;
/// How many rows a list has, also if the read takes only the first ones.
pub const ALL_ROWS: &str = "all_rows";

/// How each job ended last, and its last failure. An answer without room for all jobs keeps those that have failed.
fn last_ends() -> String {
    format!(
        "LEFT JOIN (SELECT n.job_id,MAX(n.instance_id) AS last_end,MAX(CASE WHEN n.run_status=0 THEN n.instance_id ELSE 0 END) AS last_failure
 FROM (SELECT TOP ({NEWEST_RECORDS}) instance_id,job_id,step_id,run_status FROM msdb.dbo.sysjobhistory ORDER BY instance_id DESC) n
 WHERE n.step_id=0 GROUP BY n.job_id) f ON f.job_id=j.job_id"
    )
}
const FAILED_FIRST: &str =
    "CASE WHEN f.last_failure=f.last_end THEN 0 WHEN f.last_failure>0 THEN 1 ELSE 2 END,f.last_failure DESC,";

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
    let (ends, order) = if history { (last_ends(), FAILED_FIRST) } else { (String::new(), "") };
    format!(
        r#"SELECT TOP (@P1) /* culprit */ CONVERT(varchar(40),SYSUTCDATETIME(),127)+'Z' AS observed_at,
 j.job_id,j.name,j.enabled,j.start_step_id,j.version_number,
 CONVERT(varchar(23),j.date_created,126) AS created_without_offset,
 CONVERT(varchar(23),j.date_modified,126) AS modified_without_offset,{columns},
 (SELECT COUNT(*) FROM msdb.dbo.sysjobs) AS {ALL_ROWS}
 FROM msdb.dbo.sysjobs j {join} {ends} ORDER BY {order}j.job_id"#
    )
}
pub fn steps(history: bool) -> String {
    let (ends, order) = if history { (last_ends(), FAILED_FIRST) } else { (String::new(), "") };
    format!(
        r#"SELECT TOP (@P1) /* culprit */
 CONVERT(varchar(40),SYSUTCDATETIME(),127)+'Z' AS observed_at,
 j.job_id,j.step_id,j.step_name,j.subsystem,j.database_name,
 (SELECT COUNT(*) FROM msdb.dbo.sysjobsteps) AS {ALL_ROWS}
 FROM msdb.dbo.sysjobsteps j {ends} ORDER BY {order}j.job_id,j.step_id"#
    )
}

/// First the last failure of each job with the step before it, then how each job ended last, which can end an incident,
/// then the other failures, then the newest records. If all of the newest records were looked through, nobody knows how
/// many more there are. The server sorts only numbers, and reads the texts of the records that it keeps.
pub fn history() -> String {
    format!(
        r#"SELECT /* culprit */
 CONVERT(varchar(40),SYSUTCDATETIME(),127)+'Z' AS observed_at,
 h.instance_id,h.job_id,h.step_id,h.step_name,h.run_status,h.run_date,h.run_time,h.run_duration,
 h.sql_message_id,h.sql_severity,h.retries_attempted,h.server,first_ones.record_before,
 (SELECT NULLIF(COUNT(*),{NEWEST_RECORDS}) FROM (SELECT TOP ({NEWEST_RECORDS}) instance_id FROM msdb.dbo.sysjobhistory ORDER BY instance_id DESC) n) AS {ALL_ROWS}
 FROM (SELECT TOP (@P1) j.instance_id,j.record_before,
 CASE WHEN f.last_failure IN (j.instance_id,j.record_after) THEN 0 WHEN j.instance_id=f.last_end THEN 1
 WHEN j.step_id=0 AND j.run_status=0 THEN 2 ELSE 3 END AS place,
 CASE WHEN f.last_failure=j.record_after THEN j.record_after ELSE j.instance_id END AS run
 FROM (SELECT n.instance_id,n.job_id,n.step_id,n.run_status,
 LAG(n.instance_id) OVER (PARTITION BY n.job_id ORDER BY n.instance_id) AS record_before,
 LEAD(n.instance_id) OVER (PARTITION BY n.job_id ORDER BY n.instance_id) AS record_after
 FROM (SELECT TOP ({NEWEST_RECORDS}) instance_id,job_id,step_id,run_status FROM msdb.dbo.sysjobhistory ORDER BY instance_id DESC) n) j
 {} ORDER BY place,run DESC,j.instance_id DESC) first_ones
 JOIN msdb.dbo.sysjobhistory h ON h.instance_id=first_ones.instance_id
 ORDER BY first_ones.place,first_ones.run DESC,first_ones.instance_id DESC"#,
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
        "/* culprit */ DECLARE @observed_at datetime2(7)=SYSUTCDATETIME(); SELECT /* culprit */ CONVERT(varchar(40),@observed_at,127)+'Z' AS observed_at,{session_columns},{service_columns} FROM (VALUES(1)) base(only_row) {session} {services}"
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
