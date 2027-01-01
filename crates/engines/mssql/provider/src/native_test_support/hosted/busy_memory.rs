//! A shortage of the memory that queries run with. Each query asks for as much as SQL Server gives to one, and keeps it
//! while it waits for a row.
use crate::{
    conn::{MsClient, SessionKind},
    test_support::{OwnedSourceFixture, batch, connect, until_requests},
};
use culprit_model::Result;
use tokio::task::JoinHandle;

const TABLE: &str = "dbo.culprit_wants_memory";
/// By default one query can have a quarter of all memory, so some of these get it and the others wait for them.
const QUERIES: i64 = 8;

pub struct BusyMemory {
    holder: MsClient,
    queries: Vec<JoinHandle<()>>,
}

impl BusyMemory {
    pub const QUERY: &str = "culprit-wants-memory";

    pub async fn prepare(fixture: &OwnedSourceFixture) -> Result<Self> {
        let login = |application| fixture.connection_config(fixture.database(), application);
        let mut holder = connect(&login("culprit-busy-memory"), SessionKind::User).await?;
        batch(
            &mut holder,
            &format!(
                "DROP TABLE IF EXISTS {TABLE}; CREATE TABLE {TABLE}(id int NOT NULL PRIMARY KEY,filler varchar(200) NOT NULL);
INSERT {TABLE} SELECT TOP(100) column_id+object_id*1000,name FROM sys.all_columns WHERE object_id BETWEEN 1 AND 100;"
            ),
        )
        .await;
        batch(&mut holder, &format!("BEGIN TRANSACTION; UPDATE {TABLE} SET filler='changed'")).await;
        let mut busy = Self { holder, queries: Vec::new() };
        for _ in 0..QUERIES {
            let mut query = connect(&login(Self::QUERY), SessionKind::User).await?;
            // A session of a user gives up after two seconds, and these have to wait while every read is asked.
            batch(&mut query, "SET LOCK_TIMEOUT 60000").await;
            busy.queries.push(tokio::spawn(async move {
                let sorts = format!(
                    "SELECT id,filler FROM {TABLE} WITH(UPDLOCK) ORDER BY filler OPTION(MAXDOP 1,MIN_GRANT_PERCENT=100)"
                );
                batch(&mut query, &sorts).await;
                query.close().await.unwrap();
            }));
        }
        let at_work = |waits: &str| format!("s.program_name=N'{}' AND r.wait_type {waits}", Self::QUERY);
        until_requests(&mut busy.holder, &at_work("IS NOT NULL"), QUERIES).await?;
        Ok(busy)
    }

    /// How many of the queries wait for memory. The others have it.
    pub async fn waiting(&mut self) -> Result<i64> {
        let count = format!(
            "SELECT /* culprit fixture */ COUNT_BIG(*) AS queries FROM sys.dm_exec_requests AS r \
             JOIN sys.dm_exec_sessions AS s ON s.session_id=r.session_id \
             WHERE s.program_name=N'{}' AND r.wait_type=N'RESOURCE_SEMAPHORE'",
            Self::QUERY
        );
        let row = crate::conn::query_one(&mut self.holder, &count).await.map_err(crate::conn::map_error)?;
        crate::read::integer(&row, "queries")
    }

    /// Let everybody have the rows, one after the other.
    pub async fn end(mut self) {
        batch(&mut self.holder, "ROLLBACK").await;
        let mut ended = Vec::new();
        for query in self.queries {
            ended.push(query.await);
        }
        batch(&mut self.holder, &format!("DROP TABLE {TABLE}")).await;
        self.holder.close().await.unwrap();
        ended.into_iter().for_each(|query| query.unwrap());
    }
}
