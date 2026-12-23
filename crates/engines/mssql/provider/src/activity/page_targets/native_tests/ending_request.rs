//! A request between commands can still wait on a page. Its wait has to be real before anyone follows it up.
use super::{
    fixture::{self, Fixture, execute, invalid},
    workload::CompletedWorker,
};
use crate::{
    conn::{MsClient, map_error, query},
    read::signed_integer,
    value::Rec,
};
use culprit_model::Result;
use std::time::{Duration, Instant};

const SESSIONS: usize = 48;
const RUN: Duration = Duration::from_secs(12);
const WORKLOAD: &str = "page-fixture-ending-request";
const SAMPLES: &str = "CREATE TABLE dbo.ending_request_samples(sample int NOT NULL,session_id int NOT NULL,\
 request_id int NOT NULL,start_time datetime NOT NULL,command nvarchar(32) NOT NULL,status nvarchar(30) NOT NULL,\
 has_statement bit NOT NULL,wait_type nvarchar(60) NULL,wait_time int NOT NULL,wait_resource nvarchar(256) NULL)";
// Reads only the two views that the collector's activity poll reads, and keeps every request, waiting or not.
const SAMPLER: &str = "SET NOCOUNT ON;DECLARE @n int=0,@until datetime2=DATEADD(second,9,SYSUTCDATETIME());\
WHILE SYSUTCDATETIME()<@until BEGIN SET @n+=1;\
INSERT dbo.ending_request_samples \
SELECT @n,r.session_id,r.request_id,r.start_time,r.command,r.status,\
 CASE WHEN r.sql_handle IS NULL OR r.statement_start_offset IS NULL OR r.statement_start_offset=-1 THEN 0 ELSE 1 END,\
 r.wait_type,r.wait_time,r.wait_resource \
FROM sys.dm_exec_requests r JOIN sys.dm_exec_sessions s ON s.session_id=r.session_id \
WHERE s.program_name='page-fixture-ending-request' OPTION(FORCE ORDER,LOOP JOIN,MAXDOP 1);END";
const TRIES: &str = "SELECT COUNT_BIG(*) AS looks,COALESCE(SUM(CONVERT(bigint,has_statement)),0) AS with_statement \
FROM dbo.ending_request_samples WHERE command=N'AWAITING COMMAND'";
// What the next look at the same request, a moment later, finds.
const PAGE_WAITS: &str = "SELECT COUNT_BIG(*) AS waits,\
 COALESCE(SUM(CASE WHEN next_sample=sample+1 THEN CONVERT(bigint,1) ELSE 0 END),0) AS seen_next,\
 COALESCE(SUM(CASE WHEN next_sample=sample+1 AND next_resource=wait_resource AND next_ms>wait_time \
  THEN CONVERT(bigint,1) ELSE 0 END),0) AS longer_next,\
 COALESCE(SUM(CASE WHEN next_sample=sample+1 AND next_has_statement=1 THEN CONVERT(bigint,1) ELSE 0 END),0) AS statement_next \
FROM (SELECT command,sample,wait_type,wait_time,wait_resource,\
 LEAD(sample) OVER(PARTITION BY session_id,request_id,start_time ORDER BY sample) AS next_sample,\
 LEAD(wait_resource) OVER(PARTITION BY session_id,request_id,start_time ORDER BY sample) AS next_resource,\
 LEAD(wait_time) OVER(PARTITION BY session_id,request_id,start_time ORDER BY sample) AS next_ms,\
 LEAD(CONVERT(int,has_statement)) OVER(PARTITION BY session_id,request_id,start_time ORDER BY sample) AS next_has_statement \
 FROM dbo.ending_request_samples) seen WHERE command=N'AWAITING COMMAND' AND wait_type LIKE 'PAGELATCH%'";

#[tokio::test]
#[ignore = "requires disposable loopback SQL Server and CULPRIT_MSSQL_SOURCE_TEST_PORT / CULPRIT_MSSQL_SOURCE_TEST_PASSWORD"]
async fn local_a_request_between_commands_really_waits_for_its_page() {
    fixture::run(|fixture| Box::pin(prove(fixture))).await;
}

async fn prove(fixture: &mut Fixture) -> Result<()> {
    let mut observer = fixture.client("page-fixture-ending-observer").await?;
    execute(&mut observer, SAMPLES).await?;
    let clients = futures_util::future::try_join_all((0..SESSIONS).map(|_| fixture.client(WORKLOAD))).await?;
    let until = Instant::now() + RUN;
    for (index, mut client) in clients.into_iter().enumerate() {
        fixture.workers.push(Some(tokio::spawn(async move {
            let mut batches = 0;
            while Instant::now() < until {
                // A table variable of an ad hoc batch is dropped after its last statement, on shared tempdb pages.
                let sql = format!(
                    "DECLARE @a TABLE(id int PRIMARY KEY,v char(64) UNIQUE);DECLARE @b TABLE(id int PRIMARY KEY,v char(64) UNIQUE);\
                     INSERT @a VALUES({index},'{batches}');INSERT @b SELECT id,v FROM @a"
                );
                execute(&mut client, &sql).await?;
                batches += 1;
            }
            client.close().await.map_err(map_error)?;
            Ok(CompletedWorker { pattern: 0, inserts: batches })
        })));
    }
    execute(&mut observer, SAMPLER).await?;
    fixture.finish_workload().await?;
    let tries = single(&mut observer, TRIES).await?;
    let waits = single(&mut observer, PAGE_WAITS).await?;
    observer.close().await.map_err(map_error)?;
    println!("looks: {tries:?}, page waits: {waits:?}");
    if signed_integer(&tries, "looks")? == 0 || signed_integer(&waits, "waits")? == 0 {
        return Err(invalid("the workload showed no page latch wait between two commands"));
    }
    assert_eq!(signed_integer(&tries, "with_statement")?, 0, "a request between commands has no active statement");
    assert!(signed_integer(&waits, "seen_next")? > 0, "the same request is still there at the next look");
    assert!(signed_integer(&waits, "longer_next")? > 0, "it still waits for the same page, and for longer");
    assert_eq!(signed_integer(&waits, "statement_next")?, 0, "its statement doesn't come back");
    Ok(())
}

async fn single(client: &mut MsClient, sql: &str) -> Result<Rec> {
    let mut rows = query(client, sql).await.map_err(map_error)?;
    if rows.len() != 1 {
        return Err(invalid("a summary has exactly one row"));
    }
    Ok(rows.remove(0))
}
