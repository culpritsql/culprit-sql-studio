//! An admitted fixture client holds and releases the exact selected blocker.
use super::*;
use crate::test_support::config;
use culprit_model::NativeActivityIdentity;

pub struct HeldBlocker {
    client: MsClient,
    actor: NativeActivityIdentity,
}
impl HeldBlocker {
    pub async fn open(fixture: &OwnedSourceFixture, database: &str) -> Self {
        let mut client = crate::test_support::connect(
            &config(fixture.port, database, fixture.password().expose_secret(), "scalar-original-blocker"),
            SessionKind::User,
        )
        .await
        .unwrap();
        let prepared = AssertUnwindSafe(async {
            verify_owned_source(&mut client).await.unwrap();
            let native = crate::conn::query_one(
                &mut client,
                "SELECT /* culprit fixture */ @@SPID AS id,CONVERT(varchar(40),CAST(login_time AS datetime2),126) AS generation FROM sys.dm_exec_sessions WHERE session_id=@@SPID",
            )
            .await
            .unwrap();
            let actor = NativeActivityIdentity {
                id: crate::read::signed_integer(&native, "id").unwrap().to_string(),
                generation: crate::sql_time::native_time(&crate::read::text(&native, "generation").unwrap()).unwrap(),
            };
            // Only a lock is planted: no row, statistic, index, procedure, input or plan policy is changed.
            batch(&mut client, "BEGIN TRAN;SELECT id FROM dbo.scalar_rows WITH(TABLOCKX,HOLDLOCK) WHERE id=1").await;
            actor
        })
        .catch_unwind()
        .await;
        match prepared {
            Ok(actor) => Self { client, actor },
            Err(original) => {
                let _ = client.close().await;
                std::panic::resume_unwind(original);
            }
        }
    }

    pub fn actor(&self) -> &NativeActivityIdentity {
        &self.actor
    }

    pub async fn observe_and_release<T>(mut self, observe: impl AsyncFnOnce(&NativeActivityIdentity) -> T) -> T {
        let captured = AssertUnwindSafe(observe(&self.actor)).catch_unwind().await;
        // Settle the same fixture owner even if the host's archived observer fails.
        let released = AssertUnwindSafe(batch(&mut self.client, "ROLLBACK")).catch_unwind().await;
        let closed = self.client.close().await;
        let result = match captured {
            Ok(result) => result,
            Err(original) => std::panic::resume_unwind(original),
        };
        if let Err(original) = released {
            std::panic::resume_unwind(original);
        }
        closed.unwrap();
        result
    }
}
