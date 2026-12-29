//! Stage the independent same-name tables and hold their original actors until capture settles.
use super::{
    super::fixture::{self, Fixture, actors},
    CompletedWorker, PageFixture,
};
use crate::{
    conn::MsClient,
    read::integer,
    test_support::owned_case::{self, unexpected},
};
use culprit_model::Result;
use tokio_util::sync::CancellationToken;

pub const GATE_APP: &str = "schema-queue-pending-main";
pub const OTHER_APP: &str = "schema-queue-pending-other";
pub const VICTIM_APP: &str = "schema-queue-affected-main";
const SETUP: &str = "EXEC(N'CREATE SCHEMA queue_other');CREATE TABLE queue_other.page_fixture_select(id int NOT NULL PRIMARY KEY);INSERT queue_other.page_fixture_select VALUES(0)";
const HOLD: &str = "SET LOCK_TIMEOUT 1000;BEGIN TRANSACTION;UPDATE dbo.page_fixture_select WITH(ROWLOCK) SET id=-1 WHERE id=0;UPDATE queue_other.page_fixture_select WITH(ROWLOCK) SET id=-1 WHERE id=0";
const GATE: &str = "SET NOCOUNT ON;SET LOCK_TIMEOUT 20000;BEGIN TRANSACTION;ALTER TABLE dbo.page_fixture_select ADD queue_column int NULL;ROLLBACK TRANSACTION;SELECT CONVERT(bigint,1) AS completed";
const OTHER: &str = "SET NOCOUNT ON;SET LOCK_TIMEOUT 20000;BEGIN TRANSACTION;ALTER TABLE queue_other.page_fixture_select ADD queue_column int NULL;ROLLBACK TRANSACTION;SELECT CONVERT(bigint,1) AS completed";
// Delay arranges the fixture. Only the actual native pointers/resources/modes can prove the queue.
const VICTIM: &str = "SET NOCOUNT ON;SET LOCK_TIMEOUT 20000;WAITFOR DELAY '00:00:01';BEGIN TRANSACTION;DECLARE @n bigint;SELECT @n=COUNT_BIG(*) FROM dbo.page_fixture_select WITH(READCOMMITTEDLOCK);ROLLBACK TRANSACTION;SELECT @n AS completed";

impl PageFixture<'_> {
    pub async fn start_schema_queue(&mut self, cancellation: &CancellationToken) -> Result<(i64, i64)> {
        let objects = setup(self.0, cancellation).await?;
        start_actors(self.0, cancellation).await?;
        // Both changes wait for the holder, and the reader has waited behind its own for half a second.
        let such = format!(
            "s.program_name IN (N'{GATE_APP}',N'{OTHER_APP}',N'{VICTIM_APP}') AND r.wait_type LIKE N'LCK[_]M[_]%' \
             AND r.wait_time>=500"
        );
        self.0.until_requests(&such, 3, cancellation).await?;
        Ok(objects)
    }

    pub fn any_worker_finished(&self) -> bool {
        self.0.workers.iter().flatten().any(|worker| worker.is_finished())
    }
}

async fn setup(fixture: &Fixture, cancellation: &CancellationToken) -> Result<(i64, i64)> {
    owned_case::require_active(cancellation)?;
    let mut setup = fixture.client("schema-queue-setup").await?;
    let result=async {
        owned_case::require_active(cancellation)?;fixture::execute(&mut setup,SETUP).await?;
        owned_case::require_active(cancellation)?;
        let rows=crate::conn::query(&mut setup,"SELECT /* culprit fixture */ OBJECT_ID(N'dbo.page_fixture_select') AS object_id,OBJECT_ID(N'queue_other.page_fixture_select') AS other_object_id").await.map_err(crate::conn::map_error)?;
        let [row]=rows.as_slice() else{return Err(unexpected());};
        let object=integer(row,"object_id")?;let other=integer(row,"other_object_id")?;
        if object<=0 || other<=0 || object==other{return Err(unexpected());}Ok((object,other))
    }.await;
    let retired = owned_case::retire(setup).await;
    let result = result?;
    retired?;
    Ok(result)
}
async fn start_actors(fixture: &mut Fixture, cancellation: &CancellationToken) -> Result<()> {
    fixture.require_idle_workload()?;
    let mut clients: Vec<(MsClient, u8, String)> = Vec::new();
    for (application, kind, statement) in [(GATE_APP, 0, GATE), (VICTIM_APP, 1, VICTIM), (OTHER_APP, 2, OTHER)] {
        let connected = async {
            owned_case::require_active(cancellation)?;
            fixture.client(application).await
        }
        .await;
        match connected {
            Ok(client) => clients.push((client, kind, statement.into())),
            Err(original) => {
                for (client, _, _) in clients {
                    let _ = owned_case::retire(client).await;
                }
                return Err(original);
            }
        }
    }
    if let Err(original) = owned_case::require_active(cancellation) {
        for (client, _, _) in clients {
            let _ = owned_case::retire(client).await;
        }
        return Err(original);
    }
    let prepared = async {
        owned_case::require_active(cancellation)?;
        let (victim, _, _) = clients.get_mut(1).ok_or(unexpected())?;
        // Compile/drain the identical bounded victim batch on the same actor before any fixture lock exists.
        // Actual native locator/resource/transaction witnesses remain mandatory after it starts again.
        fixture::execute(victim, VICTIM).await?;
        owned_case::require_active(cancellation)?;
        fixture.start_holder_gate_with_statement(HOLD).await?;
        owned_case::require_active(cancellation)
    }
    .await;
    if let Err(original) = prepared {
        for (client, _, _) in clients {
            let _ = owned_case::retire(client).await;
        }
        return Err(original);
    }
    actors::start(&mut fixture.workers, clients, |pattern, row| {
        Ok(CompletedWorker { pattern, inserts: actors::completion_count(row, "completed")? })
    })
    .await?;
    Ok(())
}
