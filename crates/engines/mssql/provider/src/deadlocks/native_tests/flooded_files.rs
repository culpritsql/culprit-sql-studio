//! A real SQL Server writes many failures into two files, and the read has to find the newest of them. It counts on how
//! SQL Server names its files, orders their blocks and compares times, so this runs on every version that is tested.
use super::*;
use crate::{
    conn::MsClient,
    read::{Parameter, ReadResult},
    value::Rec,
};
use chrono::{DateTime, Utc};
use culprit_model::{coverage::UnreadLog, parse_utc_instant};
use culprit_mssql_knowledge::{
    deadlock_history::reads::system_health::fixture::quote,
    native_failures::reads::{MAX_EVENT_ROWS, fixture::Reads},
    session::SqlServerSession,
};
use std::{
    collections::BTreeSet,
    time::{Duration, Instant},
};

/// So many happen after each start of the session, and SQL Server begins a new file each time. A whole flood
/// can be in one block, and in some hours a read has to go through all of it.
const FLOODS: [i64; 2] = [2_000, 3_000];

#[tokio::test]
#[ignore = "requires nonce-owned disposable SQL Server and private native receipts"]
async fn the_newest_failures_of_a_flood_are_found_and_the_answer_names_what_is_missing() {
    owned_fixture::run("flooded-files", EventFile::Absolute, |fixture| {
        Box::pin(async move {
            let session = fixture.additional_session("flood")?;
            let files = quote(&fixture.file_stem);
            let mut admin = fixture.admin().await?;
            let create = format!(
                "CREATE EVENT SESSION [{session}] ON SERVER ADD EVENT sqlserver.error_reported(WHERE(error_number=50000))
                 ADD TARGET package0.event_file(SET filename=N'{files}_flood.xel')
                 WITH(MAX_MEMORY=4096 KB,EVENT_RETENTION_MODE=ALLOW_SINGLE_EVENT_LOSS,MAX_DISPATCH_LATENCY=1 SECONDS)"
            );
            execute(&mut admin, &create).await.map_err(map_error)?;
            let start = format!("ALTER EVENT SESSION [{session}] ON SERVER STATE=START");
            let stop = format!("ALTER EVENT SESSION [{session}] ON SERVER STATE=STOP");
            for times in FLOODS {
                execute(&mut admin, &format!("{start}; {}; {stop}", failures(times))).await.map_err(map_error)?;
            }
            let written = Written::read(&mut admin, &files).await?;
            assert_eq!(written.floods.len(), FLOODS.len(), "each start of the session began a file: {:?}", written.floods);
            // SQL Server allows no session with this event to promise that it loses none.
            assert!(written.times.len() as i64 > FLOODS.iter().sum::<i64>() / 2, "{}", written.times.len());

            for by_time in [true, false] {
                let mut reads = Reads::new(by_time);
                for read in 1.. {
                    let answer = Answer::next(&mut reads, fixture, &written).await?;
                    let (listed, complete) = (answer.listed == written.newest(), written.complete());
                    if listed && answer.complete == complete {
                        break;
                    }
                    let most = if answer.by_time { 4 } else { 10 };
                    assert!(
                        read < most,
                        "after {read} reads: by time {}, the newest are listed {listed}, {} of {complete} are complete",
                        answer.by_time,
                        answer.complete
                    );
                }
            }

            // One failure more comes after a flood that a read has only a part of. In some hours no time says that it's newer,
            // and the next reads have to look behind the block that they were in.
            for by_time in [true, false] {
                let before = Written::read(&mut admin, &files).await?.times.len();
                execute(&mut admin, &format!("{start}; {}", failures(FLOODS[1]))).await.map_err(map_error)?;
                let flooded = Written::after(&mut admin, &files, before + FLOODS[1] as usize / 2).await?;
                let mut reads = Reads::new(by_time);
                Answer::next(&mut reads, fixture, &flooded).await?;
                execute(&mut admin, &failures(1)).await.map_err(map_error)?;
                let written = Written::after(&mut admin, &files, flooded.times.len()).await?;
                for read in 1.. {
                    let answer = Answer::next(&mut reads, fixture, &written).await?;
                    if answer.listed.last() == written.times.last() {
                        break;
                    }
                    assert!(read < 3, "{}: the failure behind the flood isn't there after {read} reads", answer.by_time);
                }
                execute(&mut admin, &stop).await.map_err(map_error)?;
            }
            Ok(())
        })
    })
    .await
    .unwrap();
}

fn failures(times: i64) -> String {
    format!(
        "DECLARE @i int=0; WHILE @i<{times} BEGIN BEGIN TRY THROW 50000,N'planted failure',1; END TRY
         BEGIN CATCH SET @i+=1; END CATCH END"
    )
}

/// What SQL Server itself finds in the files, without the read.
struct Written {
    floods: BTreeSet<String>,
    times: Vec<DateTime<Utc>>,
}

impl Written {
    async fn read(admin: &mut MsClient, files: &str) -> Result<Self> {
        let sql = format!(
            "SELECT file_name,CONVERT(varchar(40),timestamp_utc,127)+'Z' AS at
             FROM sys.fn_xe_file_target_read_file(N'{files}*.xel',NULL,NULL,NULL) WHERE object_name=N'error_reported'"
        );
        let rows = crate::conn::query(admin, &sql).await.map_err(map_error)?;
        let floods = rows.iter().map(|row| row.string("file_name")).filter(|file| file.contains("_flood_")).collect();
        let mut times = rows.iter().map(|row| time(&row.string("at"))).collect::<Result<Vec<_>>>()?;
        times.sort_unstable();
        Ok(Self { floods, times })
    }

    /// The session goes on, and writes what it has within a second. It's over when there are more than so many, and no new
    /// ones for longer than that.
    async fn after(admin: &mut MsClient, files: &str, before: usize) -> Result<Self> {
        let mut last = Self::read(admin, files).await?;
        for _ in 0..30 {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let now = Self::read(admin, files).await?;
            if now.times.len() > before && now.times.len() == last.times.len() {
                return Ok(now);
            }
            last = now;
        }
        panic!("only {} failures are in the files after a minute", last.times.len());
    }

    /// All that the list has room for.
    fn newest(&self) -> &[DateTime<Utc>] {
        &self.times[self.times.len() - MAX_EVENT_ROWS..]
    }

    /// So many of those an answer can call complete. SQL Server shows whole milliseconds, and a fast one writes more
    /// failures in one of them than the list has room for. Then nobody can say which of them are missing, so none of that
    /// millisecond counts.
    fn complete(&self) -> usize {
        let left_out = self.times[self.times.len() - MAX_EVENT_ROWS - 1];
        self.newest().iter().filter(|at| **at > left_out).count()
    }
}

/// A question takes about so long on a machine of GitHub, and each event that the function returns for it.
const QUESTION: Duration = Duration::from_millis(5);
const EVENT: Duration = Duration::from_micros(30);

/// The real server with a clock that counts work. A read ends by its time, so how many reads it takes would otherwise
/// say how fast this machine is. Slow servers are played in `native_failures::reads::kept::tests`.
struct Paced {
    reader: ReadSession,
    began: Instant,
    worked: Duration,
}

#[async_trait::async_trait]
impl SqlServerSession for Paced {
    fn declared_use(&self) -> culprit_protocol::recipes::ReadUse {
        self.reader.declared_use()
    }

    fn engine(&self) -> culprit_model::Engine {
        self.reader.engine()
    }

    async fn query(&mut self, sql: &str, parameters: Vec<Parameter>, row_limit: usize) -> ReadResult<Vec<Rec>> {
        // The function returns the events again that the statement skips.
        let skipped = match parameters.get(3) {
            Some(Parameter::Integer(done)) if sql.contains("number>@P4") => *done as u32,
            _ => 0,
        };
        let rows = self.reader.query(sql, parameters, row_limit).await;
        self.worked += QUESTION + EVENT * (skipped + rows.as_ref().map_or(0, Vec::len) as u32);
        rows
    }

    fn queries(&self) -> u32 {
        self.reader.queries()
    }

    fn now(&self) -> Instant {
        self.began + self.worked
    }

    fn connection_generation(&self) -> Option<u64> {
        self.reader.connection_generation()
    }

    async fn close(&mut self) -> SourceShutdown {
        self.reader.close().await
    }
}

struct Answer {
    listed: Vec<DateTime<Utc>>,
    /// How many of them are of the time that it calls complete.
    complete: usize,
    by_time: bool,
}

impl Answer {
    /// One read as a collector does it. Whatever its answer calls complete is complete.
    async fn next(reads: &mut Reads, fixture: &owned_fixture::Fixture, written: &Written) -> Result<Self> {
        let now = time(&fixture.native_time().await?)?;
        let reader = ReadSession::new(fixture.admitted.pool.clone(), reads.budget.clone());
        let mut reader = Paced { reader, began: Instant::now(), worked: Duration::ZERO };
        let answer = reads.next(&mut reader, &format!("{}_*.xel", fixture.file_stem), now).await;
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        let (listed, unread) = answer?;
        let (after, before) = match &unread {
            Some(UnreadLog::Newest { after, before, .. }) => (after.as_deref(), before.as_deref()),
            Some(UnreadLog::Before { time }) => (None, Some(time.as_str())),
            other => panic!("so many failures have no room, and the answer says {other:?}"),
        };
        let (after, before) = (after.map(time).transpose()?, before.map(time).transpose()?);
        let has_all = !matches!(unread, Some(UnreadLog::Newest { .. }));
        let by_time = reads.found_by_time(now);
        eprintln!("by time {by_time}: {} failures, {unread:?}", listed.len());
        let is_covered = |at: &&DateTime<Utc>| {
            before.is_some_and(|before| **at >= before) && (has_all || after.is_some_and(|after| **at < after))
        };
        let told: Vec<_> = listed.iter().filter(is_covered).collect();
        assert_eq!(told, written.times.iter().filter(is_covered).collect::<Vec<_>>(), "from {before:?} to {after:?}");
        Ok(Self { complete: told.len(), listed, by_time })
    }
}

fn time(at: &str) -> Result<DateTime<Utc>> {
    parse_utc_instant(&culprit_model::time::canonical_time(at)?).map_err(|_| invalid_data())
}
