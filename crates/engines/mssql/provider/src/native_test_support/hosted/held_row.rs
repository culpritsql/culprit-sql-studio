//! What a case leaves on a server: a row that one session has changed and another one waits for, until their test ends both,
//! and a failure in the files that the server keeps for everybody.
use crate::{
    conn::{MsClient, SessionKind, map_error, query_one},
    read::signed_integer,
    test_support::{OwnedSourceFixture, batch, connect},
};
use culprit_model::Result;
use std::time::Duration;
use tokio::{task::JoinHandle, time::Instant};

/// Only of a statement in a module of its database does the server say that it isn't one of its own.
const WAITS: &str = "EXEC dbo.culprit_waits";

pub struct HeldRow {
    holder: MsClient,
    waiter: JoinHandle<()>,
    since: Instant,
    /// What the session that has the lock does at the end.
    ends_with: [&'static str; 2],
}

impl HeldRow {
    pub async fn prepare(fixture: &OwnedSourceFixture) -> Result<Self> {
        let mut holder =
            connect(&fixture.connection_config(fixture.database(), "culprit-held-row"), SessionKind::User).await?;
        batch(
            &mut holder,
            "DROP TABLE IF EXISTS dbo.culprit_held_row;
CREATE TABLE dbo.culprit_held_row(id int NOT NULL PRIMARY KEY,n int NOT NULL);
INSERT dbo.culprit_held_row(id,n) VALUES(1,0)",
        )
        .await;
        batch(
            &mut holder,
            "CREATE OR ALTER PROCEDURE dbo.culprit_waits AS UPDATE dbo.culprit_held_row SET n=2 WHERE id=1",
        )
        .await;
        let mut waiter = Self::waiter(fixture).await?;
        // The server knows the plan of a statement only after its first complete run.
        batch(&mut waiter, WAITS).await;
        // The server's clock has steps of three milliseconds. If the transaction began in the same step as its request, nobody
        // could say that it began in there.
        const TAKES_THE_ROW: &str =
            "WAITFOR DELAY '00:00:00.020'; BEGIN TRANSACTION; UPDATE dbo.culprit_held_row SET n=1 WHERE id=1";
        batch(&mut holder, TAKES_THE_ROW).await;
        let ends_with = ["ROLLBACK", "DROP PROCEDURE dbo.culprit_waits; DROP TABLE dbo.culprit_held_row"];
        Self::between(fixture, holder, waiter, ends_with).await
    }

    /// The same in a database that can only be read. Its sessions can write to tempdb, so the row is in a table there. The
    /// module came from the primary, where the pair of servers got it.
    pub async fn on_a_copy(fixture: &OwnedSourceFixture) -> Result<Self> {
        let mut holder =
            connect(&fixture.connection_config(fixture.database(), "culprit-held-row"), SessionKind::User).await?;
        batch(
            &mut holder,
            "CREATE TABLE ##culprit_held_row(id int NOT NULL PRIMARY KEY,n int NOT NULL);
INSERT ##culprit_held_row(id,n) VALUES(1,0)",
        )
        .await;
        let mut waiter = Self::waiter(fixture).await?;
        batch(&mut waiter, WAITS).await;
        batch(&mut holder, "BEGIN TRANSACTION; UPDATE ##culprit_held_row SET n=1 WHERE id=1").await;
        Self::between(fixture, holder, waiter, ["ROLLBACK", "DROP TABLE ##culprit_held_row"]).await
    }

    /// A session of a user gives up after two seconds, and this one has to wait while every read is asked. Only its limit for
    /// a lock ends that.
    async fn waiter(fixture: &OwnedSourceFixture) -> Result<MsClient> {
        let mut login = fixture.connection_config(fixture.database(), "culprit-waits-for-a-row");
        login.command_timeout(None);
        let mut waiter = connect(&login, SessionKind::User).await?;
        batch(&mut waiter, "SET LOCK_TIMEOUT 240000").await;
        Ok(waiter)
    }

    async fn between(
        fixture: &OwnedSourceFixture,
        holder: MsClient,
        mut waiter: MsClient,
        ends_with: [&'static str; 2],
    ) -> Result<Self> {
        let waiter = tokio::spawn(async move {
            batch(&mut waiter, WAITS).await;
            waiter.close().await.unwrap();
        });
        let row = Self { holder, waiter, since: Instant::now(), ends_with };
        tokio::time::timeout(Duration::from_secs(30), Box::pin(Self::until_somebody_waits(fixture)))
            .await
            .expect("somebody waits")?;
        Ok(row)
    }

    /// Asked by a third session. What took the lock stays the last thing that its session ran.
    async fn until_somebody_waits(fixture: &OwnedSourceFixture) -> Result<()> {
        const WAITING: &str = "SELECT COUNT_BIG(*) AS sessions FROM sys.dm_exec_requests AS waits
JOIN sys.dm_exec_sessions AS holds ON holds.session_id=waits.blocking_session_id
WHERE holds.program_name=N'culprit-held-row' AND holds.database_id=DB_ID()";
        let login = fixture.connection_config(fixture.database(), "culprit-looks-who-waits");
        let mut looks = connect(&login, SessionKind::User).await?;
        while signed_integer(&query_one(&mut looks, WAITING).await.map_err(map_error)?, "sessions")? == 0 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        looks.close().await.map_err(map_error)
    }

    /// Return only when the other session has waited for so long.
    pub async fn has_waited(&self, milliseconds: u32) {
        // It began a little later than this one looked at the clock.
        tokio::time::sleep_until(self.since + Duration::from_millis(u64::from(milliseconds) + 500)).await;
    }

    /// Let the other session have the row, and wait until both are done.
    pub async fn end(mut self) {
        let [gives_the_lock_back, cleans_up] = self.ends_with;
        batch(&mut self.holder, gives_the_lock_back).await;
        self.waiter.await.unwrap();
        batch(&mut self.holder, cleans_up).await;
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
