//! What a case leaves on a server: a row that one session has changed and another one waits for, until their test ends both,
//! and a failure in the files that the server keeps for everybody.
use crate::{
    conn::{MsClient, SessionKind, map_error, query_one},
    read::signed_integer,
    test_support::{OwnedSourceFixture, batch, connect},
};
use culprit_model::Result;
use std::time::Duration;
use tokio::task::JoinHandle;

const WAITS: &str = "UPDATE dbo.culprit_held_row SET n=2 WHERE id=1";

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
INSERT dbo.culprit_held_row(id,n) VALUES(1,0)",
        )
        .await;
        let mut waiter = connect(&login("culprit-waits-for-a-row"), SessionKind::User).await?;
        // The server knows the plan of a statement only after its first complete run.
        batch(&mut waiter, WAITS).await;
        batch(&mut holder, "BEGIN TRANSACTION; UPDATE dbo.culprit_held_row SET n=1 WHERE id=1").await;
        let waiter = tokio::spawn(async move {
            batch(&mut waiter, WAITS).await;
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

/// An error so severe that `system_health` keeps it on every server. The server ends the session that raises it. Only a
/// restart of the event session writes it to its file at once.
pub async fn leave_a_failure(fixture: &OwnedSourceFixture) -> Result<()> {
    let login = fixture.connection_config("master", "culprit-leaves-a-failure");
    let mut raises = connect(&login, SessionKind::User).await?;
    let raised = match raises.simple_query("RAISERROR(N'culprit fixture',20,1) WITH LOG").await {
        Ok(answer) => answer.into_results().await.map(drop),
        Err(error) => Err(error),
    };
    assert!(raised.is_err(), "the server ends this session");
    let mut writes = connect(&login, SessionKind::User).await?;
    for state in ["STOP", "START"] {
        batch(&mut writes, &format!("ALTER EVENT SESSION system_health ON SERVER STATE={state}")).await;
    }
    writes.close().await.map_err(map_error)
}
