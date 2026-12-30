//! A row that one session has changed and another one waits for, until their test ends both.
use crate::{
    conn::{MsClient, SessionKind, map_error, query_one},
    read::signed_integer,
    test_support::{OwnedSourceFixture, batch, connect},
};
use culprit_model::Result;
use std::time::Duration;
use tokio::task::JoinHandle;

pub struct HeldRow {
    holder: MsClient,
    waiter: JoinHandle<()>,
}

impl HeldRow {
    pub async fn prepare(fixture: &OwnedSourceFixture) -> Result<Self> {
        let login = |application| fixture.connection_config(fixture.database(), application);
        let mut holder = connect(&login("culprit-held-row"), SessionKind::User).await?;
        batch(
            &mut holder,
            "DROP TABLE IF EXISTS dbo.culprit_held_row;
CREATE TABLE dbo.culprit_held_row(id int NOT NULL PRIMARY KEY,n int NOT NULL);
INSERT dbo.culprit_held_row(id,n) VALUES(1,0);
BEGIN TRANSACTION;
UPDATE dbo.culprit_held_row SET n=1 WHERE id=1",
        )
        .await;
        let mut waiter = connect(&login("culprit-waits-for-a-row"), SessionKind::User).await?;
        let waiter = tokio::spawn(async move {
            batch(&mut waiter, "UPDATE dbo.culprit_held_row SET n=2 WHERE id=1").await;
            waiter.close().await.unwrap();
        });
        let mut row = Self { holder, waiter };
        tokio::time::timeout(Duration::from_secs(30), row.until_somebody_waits()).await.expect("somebody waits")?;
        Ok(row)
    }

    async fn until_somebody_waits(&mut self) -> Result<()> {
        const WAITING: &str =
            "SELECT COUNT_BIG(*) AS sessions FROM sys.dm_exec_requests WHERE blocking_session_id=@@SPID";
        while signed_integer(&query_one(&mut self.holder, WAITING).await.map_err(map_error)?, "sessions")? == 0 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Ok(())
    }

    /// Let the other session have the row, and wait until both are done.
    pub async fn end(mut self) {
        batch(&mut self.holder, "ROLLBACK").await;
        self.waiter.await.unwrap();
        batch(&mut self.holder, "DROP TABLE dbo.culprit_held_row").await;
        self.holder.close().await.unwrap();
    }
}
