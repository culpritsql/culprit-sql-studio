//! Two chains with a session in each that runs an encrypted procedure. SQL Server names its statement and keeps the text.
use crate::{
    conn::{MsClient, map_error},
    test_support::{OwnedSourceFixture, batch, clean_up, connect_patiently, until_requests},
};
use culprit_model::Result;
use tokio::task::JoinHandle;

const REMOVE: &str = "DROP PROCEDURE IF EXISTS dbo.culprit_close_day,dbo.culprit_close_month; \
                      DROP TABLE IF EXISTS dbo.culprit_hidden";
/// It waits for the first row while its session has the second one.
const WAITS: &str =
    "CREATE PROCEDURE dbo.culprit_close_day WITH ENCRYPTION AS UPDATE dbo.culprit_hidden SET n=2 WHERE id=1";
/// It has the third row until the fourth one changes.
const HOLDS: &str = "CREATE PROCEDURE dbo.culprit_close_month WITH ENCRYPTION AS
BEGIN TRANSACTION; UPDATE dbo.culprit_hidden SET n=1 WHERE id=3;
WHILE EXISTS(SELECT 1 FROM dbo.culprit_hidden WITH(NOLOCK) WHERE id=4 AND n=0) WAITFOR DELAY '00:00:00.100';
ROLLBACK";

pub struct HiddenProcedures {
    /// Has the first row, in a transaction that does nothing.
    holder: MsClient,
    looks: MsClient,
    others: Vec<JoinHandle<()>>,
}

impl HiddenProcedures {
    /// The applications of a chain, from its head on. The procedure of the second one waits.
    pub const IN_THE_MIDDLE: [&str; 3] = ["culprit-has-a-row", "culprit-closes-the-day", "culprit-waits-for-the-day"];
    /// The same, and the procedure is at the head.
    pub const AT_THE_HEAD: [&str; 2] = ["culprit-closes-the-month", "culprit-waits-for-the-month"];
    pub const WAITING: &str = "dbo.culprit_close_day";
    pub const HOLDING: &str = "dbo.culprit_close_month";

    pub async fn prepare(fixture: &OwnedSourceFixture) -> Result<Self> {
        let session = |application| {
            let login = fixture.connection_config(fixture.database(), application);
            async move { connect_patiently(&login).await }
        };
        let mut looks = session("culprit-looks-who-waits").await?;
        batch(&mut looks, REMOVE).await;
        batch(
            &mut looks,
            "CREATE TABLE dbo.culprit_hidden(id int NOT NULL PRIMARY KEY,n int NOT NULL);
INSERT dbo.culprit_hidden(id,n) VALUES(1,0),(2,0),(3,0),(4,0)",
        )
        .await;
        batch(&mut looks, WAITS).await;
        batch(&mut looks, HOLDS).await;
        let [has_a_row, closes_the_day, waits_for_the_day] = Self::IN_THE_MIDDLE;
        let [closes_the_month, waits_for_the_month] = Self::AT_THE_HEAD;
        let mut holder = session(has_a_row).await?;
        batch(&mut holder, "BEGIN TRANSACTION; UPDATE dbo.culprit_hidden SET n=1 WHERE id=1").await;
        let mut scene = Self { holder, looks, others: Vec::new() };
        for (application, first, then, state) in [
            (
                closes_the_day,
                "BEGIN TRANSACTION; UPDATE dbo.culprit_hidden SET n=1 WHERE id=2",
                "EXEC dbo.culprit_close_day; ROLLBACK",
                "r.blocking_session_id<>0",
            ),
            (waits_for_the_day, "", "UPDATE dbo.culprit_hidden SET n=3 WHERE id=2", "r.blocking_session_id<>0"),
            (closes_the_month, "", "EXEC dbo.culprit_close_month", "r.wait_type=N'WAITFOR'"),
            (waits_for_the_month, "", "UPDATE dbo.culprit_hidden SET n=3 WHERE id=3", "r.blocking_session_id<>0"),
        ] {
            let mut client = session(application).await?;
            if !first.is_empty() {
                batch(&mut client, first).await;
            }
            scene.others.push(tokio::spawn(async move {
                batch(&mut client, then).await;
                client.close().await.unwrap();
            }));
            until_requests(&mut scene.looks, &format!("s.program_name=N'{application}' AND {state}"), 1).await?;
        }
        Ok(scene)
    }

    /// Let everybody have their rows, and remove what the scene made.
    pub async fn end(mut self) -> Result<()> {
        batch(&mut self.holder, "ROLLBACK").await;
        batch(&mut self.looks, "UPDATE dbo.culprit_hidden SET n=1 WHERE id=4").await;
        for other in self.others {
            other.await.unwrap();
        }
        self.holder.close().await.map_err(map_error)?;
        clean_up(&mut self.looks, REMOVE).await;
        self.looks.close().await.map_err(map_error)
    }
}
