//! A shortage of the memory that SQL Server compiles with. A statement that joins this many tables needs so much of it that
//! SQL Server lets only a few of them go on at a time.
use crate::{
    conn::{MsClient, SessionKind, map_error, query},
    read::{boolean, integer, optional_text, text},
    test_support::{OwnedSourceFixture, batch, connect, until_requests},
};
use culprit_model::{Error, ErrorCode, Result};
use std::{collections::BTreeMap, time::Duration};
use tokio::{
    task::JoinHandle,
    time::{Instant, sleep},
};

const TABLES: usize = 59;
/// So many sessions of each kind. SQL Server lets as many of them go on as it has processors, and those of the live jobs have
/// up to four. All others wait, so there has to be somebody left at every moment.
const OF_EACH: usize = 8;
/// The case is ready when so many wait in each of so many looks in a row. One look with one of them says nothing about the
/// next moment.
const WAITING: usize = 3;
const LOOKS_IN_A_ROW: usize = 5;
const WAITS: &str = "RESOURCE_SEMAPHORE_QUERY_COMPILE";
/// The machines of the live jobs have two to four processors, and all sessions want one.
const LONGEST: Duration = Duration::from_secs(60);

pub struct BusyCompilers {
    admin: MsClient,
    sessions: Vec<JoinHandle<()>>,
}

/// What the server shows about one request at one moment.
#[derive(Clone, Debug)]
pub struct SeenRequest {
    pub application: String,
    pub session: i64,
    pub status: String,
    pub command: String,
    pub wait: Option<String>,
    pub has_plan: bool,
    /// Whether the server says already which statement it is and which plan it has.
    pub has_query_hash: bool,
    pub has_plan_hash: bool,
    pub cpu_ms: i64,
}

impl SeenRequest {
    pub fn waits_to_compile(&self) -> bool {
        self.wait.as_deref() == Some(WAITS)
    }
}

/// One look at the requests of the case, and at how many compile and wait at each gateway.
#[derive(Clone, Debug)]
pub struct CompileLook {
    pub requests: Vec<SeenRequest>,
    pub gateways: BTreeMap<String, [i64; 2]>,
}

impl CompileLook {
    /// How many of the case wait for memory to compile.
    pub fn waiting(&self) -> usize {
        self.requests.iter().filter(|request| request.waits_to_compile()).count()
    }
}

impl BusyCompilers {
    /// The server knows the statement of these and compiles it again each time.
    pub const AGAIN: &str = "culprit-compiles-again";
    /// The server never saw the text of these before.
    pub const NEW: &str = "culprit-compiles-a-new-text";
    /// It uses the processor and never has a plan, but compiles nothing.
    pub const WITHOUT_A_PLAN: &str = "culprit-checks-tables";
    /// These two run one statement for a while and compile it only once.
    pub const READS: &str = "culprit-only-reads";
    pub const WRITES: &str = "culprit-inserts-what-it-reads";
    const APPLICATIONS: [&str; 5] = [Self::AGAIN, Self::NEW, Self::WITHOUT_A_PLAN, Self::READS, Self::WRITES];

    pub async fn prepare(fixture: &OwnedSourceFixture) -> Result<Self> {
        // On a slow machine it takes longer than a connection of the tests waits until it's the turn of each of them.
        let login = |application| {
            let mut login = fixture.connection_config(fixture.database(), application);
            login.command_timeout(None);
            login
        };
        let of_admin = fixture.connection_config(fixture.database(), "culprit-busy-compilers");
        let mut admin = connect(&of_admin, SessionKind::User).await?;
        batch(&mut admin, &Self::drop_tables()).await;
        batch(
            &mut admin,
            &format!(
                "SET NOCOUNT ON; DECLARE @n int=1,@sql nvarchar(max);
WHILE @n<={TABLES}
BEGIN
 SET @sql=CONCAT(N'CREATE TABLE dbo.culprit_joined_',@n,N'(id int IDENTITY PRIMARY KEY,customer int NOT NULL,state tinyint NOT NULL,INDEX by_customer(customer,state));
INSERT dbo.culprit_joined_',@n,N'(customer,state) SELECT TOP(500) ABS(a.column_id*',@n,N')%97,a.column_id%5 FROM sys.all_columns a;');
 EXEC(@sql); SET @n+=1;
END"
            ),
        )
        .await;
        let mut busy = Self { admin, sessions: Vec::new() };
        batch(&mut busy.admin, "CREATE TABLE dbo.culprit_joined_result(id int NOT NULL)").await;
        // Each of them compares 125 million rows and finds none.
        let slow = "SELECT a.id FROM dbo.culprit_joined_1 a CROSS JOIN dbo.culprit_joined_2 b \
                    CROSS JOIN dbo.culprit_joined_3 c WHERE a.id+b.id+c.id<0 OPTION(MAXDOP 1)";
        for (application, statement) in
            [(Self::READS, slow.to_owned()), (Self::WRITES, format!("INSERT dbo.culprit_joined_result(id) {slow}"))]
        {
            let mut runs = connect(&login(application), SessionKind::User).await?;
            busy.sessions.push(tokio::spawn(async move {
                loop {
                    batch(&mut runs, &statement).await;
                }
            }));
        }
        let text = Self::text();
        for session in 0..OF_EACH {
            let mut again = connect(&login(Self::AGAIN), SessionKind::User).await?;
            let known = format!("{text} OPTION(RECOMPILE,MAXDOP 1)");
            busy.sessions.push(tokio::spawn(async move {
                loop {
                    batch(&mut again, &known).await;
                }
            }));
            let (mut new, text) = (connect(&login(Self::NEW), SessionKind::User).await?, text.clone());
            busy.sessions.push(tokio::spawn(async move {
                let mut round = 0u64;
                loop {
                    batch(&mut new, &format!("/* {session}.{round} */ {text} OPTION(MAXDOP 1)")).await;
                    round += 1;
                }
            }));
        }
        let mut checks = connect(&login(Self::WITHOUT_A_PLAN), SessionKind::User).await?;
        busy.sessions.push(tokio::spawn(async move {
            loop {
                batch(&mut checks, "DBCC CHECKDB WITH NO_INFOMSGS").await;
            }
        }));
        let deadline = Instant::now() + LONGEST;
        let mut in_a_row = 0;
        while in_a_row < LOOKS_IN_A_ROW {
            let look = busy.look().await?;
            in_a_row = if look.waiting() >= WAITING { in_a_row + 1 } else { 0 };
            if Instant::now() > deadline {
                busy.end().await;
                let message = format!("too few wait for memory to compile: {look:?}");
                return Err(Error::new(ErrorCode::InvalidInput, message));
            }
            sleep(Duration::from_millis(50)).await;
        }
        Ok(busy)
    }

    fn text() -> String {
        let joins = (2..=TABLES).map(|n| {
            format!(
                "JOIN dbo.culprit_joined_{n} t{n} ON t{n}.customer=t1.customer AND t{n}.state=t{before}.state",
                before = n - 1
            )
        });
        let joins = joins.collect::<Vec<_>>().join(" ");
        // No row has this number, so the statement is over as soon as it has its plan.
        format!("SELECT COUNT_BIG(*) FROM dbo.culprit_joined_1 t1 {joins} WHERE t1.id=-1")
    }

    fn drop_tables() -> String {
        let tables = (1..=TABLES).map(|n| format!("dbo.culprit_joined_{n}")).collect::<Vec<_>>().join(",");
        format!("DROP TABLE IF EXISTS dbo.culprit_joined_result,{tables}")
    }

    /// The sessions of this case.
    fn own_sessions() -> String {
        format!("s.program_name IN(N'{}')", Self::APPLICATIONS.join("',N'"))
    }

    pub async fn look(&mut self) -> Result<CompileLook> {
        let requests = format!(
            "SELECT /* culprit fixture */ s.program_name AS application,CONVERT(bigint,r.session_id) AS session,r.status,r.command,\
             r.wait_type,CONVERT(bit,CASE WHEN r.plan_handle IS NULL THEN 0 ELSE 1 END) AS has_plan,\
             CONVERT(bit,CASE WHEN r.query_hash<>0x0000000000000000 THEN 1 ELSE 0 END) AS has_query_hash,\
             CONVERT(bit,CASE WHEN r.query_plan_hash<>0x0000000000000000 THEN 1 ELSE 0 END) AS has_plan_hash,CONVERT(bigint,r.cpu_time) AS cpu_ms \
             FROM sys.dm_exec_requests AS r JOIN sys.dm_exec_sessions AS s ON s.session_id=r.session_id \
             WHERE {} OPTION(MAXDOP 1)",
            Self::own_sessions()
        );
        const GATEWAYS: &str = "SELECT /* culprit fixture */ name,CONVERT(bigint,SUM(active_count)) AS compiling,CONVERT(bigint,SUM(waiter_count)) AS waiting \
             FROM sys.dm_exec_query_optimizer_memory_gateways GROUP BY name OPTION(MAXDOP 1)";
        let mut look = CompileLook { requests: Vec::new(), gateways: BTreeMap::new() };
        for row in query(&mut self.admin, &requests).await.map_err(map_error)? {
            look.requests.push(SeenRequest {
                application: text(&row, "application")?,
                session: integer(&row, "session")?,
                status: text(&row, "status")?,
                command: text(&row, "command")?,
                wait: optional_text(&row, "wait_type")?,
                has_plan: boolean(&row, "has_plan")?,
                has_query_hash: boolean(&row, "has_query_hash")?,
                has_plan_hash: boolean(&row, "has_plan_hash")?,
                cpu_ms: integer(&row, "cpu_ms")?,
            });
        }
        for row in query(&mut self.admin, GATEWAYS).await.map_err(map_error)? {
            look.gateways.insert(text(&row, "name")?, [integer(&row, "compiling")?, integer(&row, "waiting")?]);
        }
        Ok(look)
    }

    /// Nobody waits until the last statement has its plan. A session that hangs up ends its statement.
    pub async fn end(mut self) {
        for session in &self.sessions {
            session.abort();
        }
        let mut failed = Vec::new();
        for session in self.sessions {
            failed.extend(session.await.err().filter(|error| !error.is_cancelled()));
        }
        let ended = until_requests(&mut self.admin, &Self::own_sessions(), 0).await;
        batch(&mut self.admin, &Self::drop_tables()).await;
        self.admin.close().await.unwrap();
        ended.unwrap();
        assert!(failed.is_empty(), "a session of the case ended by itself: {failed:?}");
    }
}
