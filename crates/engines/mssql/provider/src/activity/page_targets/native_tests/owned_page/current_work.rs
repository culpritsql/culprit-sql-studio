//! Own the real blocked COUNT actor through dispatch and complete retirement.
use super::{
    super::fixture::{Fixture, actors, invalid},
    CompletedWorker, PageFixture,
};
use crate::{conn::MsClient, read::text, test_support::owned_case};
use culprit_model::{NativeActivityIdentity, Result};
use culprit_read::cancellation::CollectionCancellation;

const APPLICATION: &str = "current-request-work-owned-actor";
const WORK: &str = "SET LOCK_TIMEOUT 15000;SELECT COUNT_BIG(*) AS completed FROM dbo.page_fixture_select WITH(READCOMMITTEDLOCK) OPTION(MAXDOP 1)";

impl PageFixture<'_> {
    pub async fn start_current_work(
        &mut self,
        previous: Option<&NativeActivityIdentity>,
        cancellation: &CollectionCancellation,
    ) -> Result<NativeActivityIdentity> {
        let (client, session) = Box::pin(prepare_actor(self.0, cancellation)).await?;
        if previous == Some(&session) {
            owned_case::retire(client).await?;
            return Err(invalid("fresh actor login did not establish its own native generation"));
        }
        Box::pin(start_actor(self.0, client, cancellation)).await?;
        Ok(session)
    }

    pub async fn finish_current_work(&mut self, cancellation: &CollectionCancellation) -> Result<()> {
        owned_case::require_active(cancellation)?;
        self.0.release_holder_gate().await?;
        let completed = self.0.finish_workload().await?;
        if completed.len() != 1 || completed[0].inserts != 100 {
            return Err(invalid("owned current request did not drain its one exact COUNT result"));
        }
        Ok(())
    }
}

async fn prepare_actor(
    fixture: &Fixture,
    cancellation: &CollectionCancellation,
) -> Result<(MsClient, NativeActivityIdentity)> {
    owned_case::require_active(cancellation)?;
    let mut client = fixture.client(APPLICATION).await?;
    let result = async {
        owned_case::require_active(cancellation)?;
        let rows = crate::conn::query(&mut client, "SELECT /* culprit fixture */ CONVERT(varchar(16),s.session_id) AS session_id,CONVERT(varchar(40),CAST(s.login_time AS datetime2),126) AS login_time FROM sys.dm_exec_sessions s WHERE s.session_id=@@SPID").await.map_err(crate::conn::map_error)?;
        let [row] = rows.as_slice() else { return Err(invalid("owned actor identity unavailable")) };
        let session = NativeActivityIdentity {
            id:text(row,"session_id")?,
            generation:crate::sql_time::native_time(&text(row,"login_time")?)?,
        };
        if !session.is_valid() { return Err(invalid("owned actor identity malformed")); }
        owned_case::require_active(cancellation)?;
        client.simple_query(WORK).await.map_err(crate::conn::map_error)?.into_results().await.map_err(crate::conn::map_error)?;
        Ok(session)
    }.await;
    match result {
        Ok(session) => Ok((client, session)),
        Err(original) => {
            let _ = owned_case::retire(client).await;
            Err(original)
        }
    }
}
async fn start_actor(fixture: &mut Fixture, client: MsClient, cancellation: &CollectionCancellation) -> Result<()> {
    let admitted = async {
        owned_case::require_active(cancellation)?;
        fixture.start_holder_gate().await?;
        owned_case::require_active(cancellation)
    }
    .await;
    if let Err(original) = admitted {
        let _ = owned_case::retire(client).await;
        return Err(original);
    }
    actors::start(&mut fixture.workers, vec![(client, (), WORK.into())], |(), row| {
        Ok(CompletedWorker { pattern: 0, inserts: actors::completion_count(row, "completed")? })
    })
    .await?;
    Ok(())
}
