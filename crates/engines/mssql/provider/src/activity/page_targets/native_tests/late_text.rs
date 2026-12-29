//! A session changed a row and left its transaction open, and a procedure waits for that row. Then somebody begins to
//! change the procedure. SQL Server keeps its text back until that change ends.
use super::{
    fixture::{self, Fixture, actors, invalid},
    serial_input_profile::SourceEndpoint,
    workload::CompletedWorker,
};
use crate::{
    conn::{MsClient, map_error},
    read::text,
    test_support::owned_case,
};
use culprit_model::{NativeActivityIdentity, Result};
use culprit_protocol::CollectionStop;
use futures_util::future::LocalBoxFuture;
use std::{sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

/// The application of the session with the open transaction.
pub const LATE_TEXT_HEAD: &str = "page-fixture-holder-gate";
const CASE_TIMEOUT: Duration = Duration::from_secs(60);
const PROCEDURE: &str =
    "PROCEDURE dbo.late_text AS SELECT COUNT_BIG(*) AS completed FROM dbo.page_fixture_select WITH(READCOMMITTEDLOCK)";
const HOLD_A_ROW: &str =
    "SET LOCK_TIMEOUT 1000;BEGIN TRANSACTION;UPDATE dbo.page_fixture_select WITH(ROWLOCK) SET id=-1 WHERE id=1";
const WAIT_FOR_IT: &str = "SET NOCOUNT ON;SET LOCK_TIMEOUT 30000;EXEC dbo.late_text";

/// A read leaves out the text of a procedure that somebody is changing. Here it asks for that text too, and waits for it
/// longer than one of its statements may take.
fn asks_for_every_text(sql: &str) -> String {
    sql.replace("SET @changing+=@module", "SET @object=0").replace("SET LOCK_TIMEOUT 100;", "SET LOCK_TIMEOUT 30000;")
}

pub struct LateTextFixture<'a> {
    fixture: &'a mut Fixture,
    change: Option<MsClient>,
}

impl LateTextFixture<'_> {
    /// The production reader. Only its question about texts is changed.
    pub fn endpoint(&self) -> Result<SourceEndpoint> {
        let mut pool = self.fixture.isolated_pool("culprit");
        Arc::get_mut(&mut pool).ok_or_else(|| invalid("a new pool has one owner"))?.reworded =
            Some(asks_for_every_text);
        Ok(SourceEndpoint::from_pool(pool, self.fixture.port))
    }

    /// The session that waits, once it has waited for more than a second.
    pub async fn start(&mut self, cancellation: &CancellationToken) -> Result<NativeActivityIdentity> {
        owned_case::require_active(cancellation)?;
        let mut setup = self.fixture.client("late-text-setup").await?;
        fixture::execute(&mut setup, &format!("CREATE {PROCEDURE}")).await?;
        owned_case::retire(setup).await?;
        self.fixture.start_holder_gate_with_statement(HOLD_A_ROW).await?;
        let mut client = self.fixture.client("late-text-waiter").await?;
        let rows = crate::conn::query(
            &mut client,
            "SELECT /* culprit fixture */ CONVERT(varchar(16),session_id) AS id,\
             CONVERT(varchar(40),CONVERT(datetime2,login_time),126) AS login FROM sys.dm_exec_sessions \
             WHERE session_id=@@SPID",
        )
        .await
        .map_err(map_error)?;
        let [row] = rows.as_slice() else { return Err(invalid("the waiting session doesn't see itself")) };
        let waiter = NativeActivityIdentity {
            id: text(row, "id")?,
            generation: crate::sql_time::native_time(&text(row, "login")?)?,
        };
        actors::start(&mut self.fixture.workers, vec![(client, 0u8, WAIT_FOR_IT.into())], |pattern, row| {
            Ok(CompletedWorker { pattern, inserts: actors::completion_count(row, "completed")? })
        })
        .await?;
        let such = format!("r.session_id={} AND r.wait_type LIKE N'LCK[_]M[_]%' AND r.wait_time>1000", waiter.id);
        self.fixture.until_requests(&such, 1, cancellation).await?;
        Ok(waiter)
    }

    /// Ends when the lock of the procedure is there.
    pub async fn begin_the_change(&mut self) -> Result<()> {
        let mut client = self.fixture.client("late-text-change").await?;
        fixture::execute(&mut client, "SET LOCK_TIMEOUT 5000;BEGIN TRANSACTION").await?;
        fixture::execute(&mut client, &format!("ALTER {PROCEDURE}")).await?;
        self.change = Some(client);
        Ok(())
    }

    pub async fn undo_the_change(&mut self) -> Result<()> {
        let mut client = self.change.take().ok_or_else(|| invalid("nobody changes the procedure"))?;
        fixture::execute(&mut client, "ROLLBACK TRANSACTION").await?;
        owned_case::retire(client).await
    }

    pub async fn finish(&mut self) -> Result<()> {
        self.fixture.release_holder_gate().await?;
        match self.fixture.finish_workload().await?.as_slice() {
            [waiter] if waiter.inserts == 100 => Ok(()),
            _ => Err(invalid("the procedure didn't return its rows after the wait")),
        }
    }
}

pub async fn run_late_text_case(
    test: impl for<'a> FnOnce(LateTextFixture<'a>, CancellationToken) -> LocalBoxFuture<'a, Result<()>> + Send + 'static,
) {
    Box::pin(fixture::run(move |fixture| {
        Box::pin(async move {
            let cancellation = CancellationToken::new();
            let body = test(LateTextFixture { fixture, change: None }, cancellation.clone());
            let deadline = tokio::time::Instant::now() + CASE_TIMEOUT;
            let (expired, result) = owned_case::finish_case(deadline, &cancellation, body).await;
            result?;
            if expired { Err(CollectionStop::TimedOut.error()) } else { Ok(()) }
        })
    }))
    .await;
}
