//! The two ways in which tempdb has no page to give: no page is left, or everybody wants the same one. Both last until their
//! test ends them.
use crate::{
    conn::{MsClient, SessionKind, map_error, query, query_one},
    read::{integer, signed_integer, text},
    test_support::{OwnedSourceFixture, batch, connect, until_requests},
};
use culprit_model::{Error, ErrorCode, Result};
use std::time::Duration;
use tokio::{
    task::JoinHandle,
    time::{Instant, sleep},
};

/// The sessions of a case work as long as this table has a row.
const GOES_ON: &str = "dbo.culprit_busy_tempdb";
const START: &str = "DROP TABLE IF EXISTS dbo.culprit_busy_tempdb; CREATE TABLE dbo.culprit_busy_tempdb(n int); \
                     INSERT dbo.culprit_busy_tempdb VALUES(1)";
const LONGEST: Duration = Duration::from_secs(30);

/// Every data file of tempdb keeps its size, and one request has all pages that were free.
pub struct FullTempdb {
    admin: MsClient,
    owner: JoinHandle<()>,
    /// Who has the pages.
    pub session: i64,
    files_grow_again: Vec<String>,
}

impl FullTempdb {
    pub const OWNER: &str = "culprit-has-all-of-tempdb";

    pub async fn prepare(fixture: &OwnedSourceFixture) -> Result<Self> {
        const FILES: &str = "SELECT name,CONVERT(bigint,growth) AS growth,CONVERT(int,is_percent_growth) AS in_percent \
                             FROM tempdb.sys.database_files WHERE type=0";
        let login = |application| fixture.connection_config(fixture.database(), application);
        let mut admin = connect(&login("culprit-full-tempdb"), SessionKind::User).await?;
        batch(&mut admin, START).await;
        let mut files_grow_again = Vec::new();
        for file in query(&mut admin, FILES).await.map_err(map_error)? {
            let (name, growth) = (text(&file, "name")?, integer(&file, "growth")?);
            let growth =
                if integer(&file, "in_percent")? == 1 { format!("{growth}%") } else { format!("{}KB", growth * 8) };
            let grows = |by: &str| format!("ALTER DATABASE tempdb MODIFY FILE(NAME=N'{name}',FILEGROWTH={by})");
            batch(&mut admin, &grows("0")).await;
            files_grow_again.push(grows(&growth));
        }
        let mut owner = connect(&login(Self::OWNER), SessionKind::User).await?;
        // A statement that finds no page gives back those that it had, so the next one asks for half as many.
        let fills = format!(
            "SET NOCOUNT ON; CREATE TABLE #all_of_it(filler char(8000) NOT NULL); DECLARE @rows int=8192;
WHILE EXISTS(SELECT 1 FROM {GOES_ON} WITH(NOLOCK))
BEGIN
 BEGIN TRY
  INSERT #all_of_it WITH(TABLOCK) SELECT TOP(@rows) 'x' FROM sys.all_columns a CROSS JOIN sys.all_columns b OPTION(MAXDOP 1);
 END TRY
 BEGIN CATCH
  IF ERROR_NUMBER() NOT IN(1101,1105) THROW;
  IF @rows>1 SET @rows=@rows/2 ELSE WAITFOR DELAY '00:00:00.020';
 END CATCH;
END"
        );
        let owner = tokio::spawn(async move {
            batch(&mut owner, &fills).await;
            owner.close().await.unwrap();
        });
        let mut full = Self { admin, owner, session: 0, files_grow_again };
        let session = format!(
            "SELECT ISNULL(MAX(CONVERT(int,session_id)),0) AS session FROM sys.dm_exec_sessions WHERE program_name=N'{}'",
            Self::OWNER
        );
        full.session = signed_integer(&query_one(&mut full.admin, &session).await.map_err(map_error)?, "session")?;
        let deadline = Instant::now() + LONGEST;
        while !full.has_no_page().await {
            if Instant::now() > deadline {
                full.end().await;
                return Err(Error::new(ErrorCode::InvalidInput, "tempdb still has a page to give"));
            }
            sleep(Duration::from_millis(50)).await;
        }
        // The server keeps the first pages of a table that a plan has used before.
        batch(&mut full.admin, "DBCC FREEPROCCACHE WITH NO_INFOMSGS").await;
        Ok(full)
    }

    /// Whether a statement with a table of its own fails now. Everybody who needs a page would.
    pub async fn has_no_page(&mut self) -> bool {
        const NEEDS_A_PAGE: &str =
            "DECLARE @own table(n int); INSERT @own VALUES(1); SELECT COUNT_BIG(*) AS n FROM @own";
        match query(&mut self.admin, NEEDS_A_PAGE).await {
            Ok(_) => false,
            Err(error) => {
                assert!(matches!(error.code(), Some(1101 | 1105)), "another reason than a full tempdb: {error:?}");
                true
            }
        }
    }

    pub async fn end(mut self) {
        batch(&mut self.admin, &format!("DELETE {GOES_ON}")).await;
        let owner = self.owner.await;
        for file in &self.files_grow_again {
            batch(&mut self.admin, file).await;
        }
        batch(&mut self.admin, &format!("DROP TABLE {GOES_ON}")).await;
        self.admin.close().await.unwrap();
        owner.unwrap();
    }
}

/// Many sessions change their own rows of one page of tempdb, one after the other without a pause. Each of them also has a
/// table of its own there.
pub struct HotPage {
    admin: MsClient,
    writers: Vec<JoinHandle<()>>,
}

impl HotPage {
    pub const WRITER: &str = "culprit-wants-a-hot-page";
    pub const TABLE: &str = "culprit_hot_page";
    const WRITERS: usize = 16;
    /// The server fills all files of tempdb at about the same pace. So many rows have pages in each of eight files.
    const ROWS: usize = 50_000;

    /// `None` if tempdb has no other file than the first one. SQL Server shows a GUID for each of those, and none for the first.
    pub async fn prepare(fixture: &OwnedSourceFixture, is_in_the_first_file: bool) -> Result<Option<Self>> {
        const FILES: &str = "SELECT COUNT_BIG(*) AS files FROM tempdb.sys.database_files WHERE type=0";
        let login = |application| fixture.connection_config(fixture.database(), application);
        let mut admin = connect(&login("culprit-hot-page"), SessionKind::User).await?;
        let files = integer(&query_one(&mut admin, FILES).await.map_err(map_error)?, "files")?;
        if !is_in_the_first_file && files == 1 {
            admin.close().await.map_err(map_error)?;
            return Ok(None);
        }
        batch(&mut admin, START).await;
        let table = format!("tempdb.dbo.{}", Self::TABLE);
        batch(
            &mut admin,
            &format!(
                "DROP TABLE IF EXISTS {table}; \
                 CREATE TABLE {table}(id int IDENTITY NOT NULL PRIMARY KEY,changes bigint NOT NULL)"
            ),
        )
        .await;
        let first_row = Self::first_row_of_a_page(&mut admin, &table, is_in_the_first_file).await?;
        let mut hot = Self { admin, writers: Vec::new() };
        for id in (first_row..).take(Self::WRITERS) {
            let mut writer = connect(&login(Self::WRITER), SessionKind::User).await?;
            let writes = format!(
                "SET NOCOUNT ON; SELECT TOP(1000) a.name INTO #own FROM sys.all_columns a;
WHILE EXISTS(SELECT 1 FROM {GOES_ON} WITH(NOLOCK)) UPDATE {table} SET changes+=1 WHERE id={id}"
            );
            hot.writers.push(tokio::spawn(async move {
                batch(&mut writer, &writes).await;
                writer.close().await.unwrap();
            }));
        }
        let at_work = format!("s.program_name=N'{}'", Self::WRITER);
        until_requests(&mut hot.admin, &at_work, Self::WRITERS as i64).await?;
        Ok(Some(hot))
    }

    /// Where the rows of the writers begin: they are next to each other in one page of that file. After somebody filled tempdb,
    /// SQL Server gives the pages back one file after the other, and that takes some seconds. Until then, a file has none.
    async fn first_row_of_a_page(admin: &mut MsClient, table: &str, is_in_the_first_file: bool) -> Result<i64> {
        // The place of a row is its page in four bytes, its file in two and its slot in two, each beginning with the lowest.
        let file = if is_in_the_first_file { "=0x0100" } else { "<>0x0100" };
        let page = format!(
            "SELECT ISNULL(MIN(first),0) AS first FROM (SELECT MIN(CONVERT(bigint,id)) AS first \
             FROM (SELECT id,SUBSTRING(%%physloc%%,1,6) AS page FROM {table}) r \
             WHERE SUBSTRING(page,5,2){file} GROUP BY page HAVING COUNT_BIG(*)>={}) pages",
            Self::WRITERS
        );
        let more = format!(
            "INSERT {table}(changes) SELECT TOP({}) 0 FROM sys.all_columns a CROSS JOIN sys.all_columns b OPTION(MAXDOP 1)",
            Self::ROWS
        );
        let deadline = Instant::now() + LONGEST;
        while Instant::now() < deadline {
            batch(admin, &more).await;
            let first = integer(&query_one(admin, &page).await.map_err(map_error)?, "first")?;
            if first > 0 {
                return Ok(first);
            }
            sleep(Duration::from_millis(250)).await;
        }
        Err(Error::new(ErrorCode::InvalidInput, "the table got no page in that file of tempdb"))
    }

    pub async fn end(mut self) {
        batch(&mut self.admin, &format!("DELETE {GOES_ON}")).await;
        let mut ended = Vec::new();
        for writer in self.writers {
            ended.push(writer.await);
        }
        batch(&mut self.admin, &format!("DROP TABLE {GOES_ON}; DROP TABLE tempdb.dbo.{}", Self::TABLE)).await;
        self.admin.close().await.unwrap();
        ended.into_iter().for_each(|writer| writer.unwrap());
    }
}
