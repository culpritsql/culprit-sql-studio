//! A statement that runs until its test ends it, and not for a certain time.
use crate::{
    conn::{MsClient, SessionKind, query_one},
    read::signed_integer,
    test_support::{batch, config, connect},
};
use std::time::Duration;

/// Holds the lock that the statement waits for.
pub struct HeldStatement {
    holder: MsClient,
    session: Option<i64>,
}

impl HeldStatement {
    pub const SQL: &str = "EXEC sys.sp_getapplock @Resource=N'culprit-held-statement',@LockMode=N'Shared',\
                           @LockOwner=N'Session',@LockTimeout=-1";

    /// Whoever sends `SQL` in `master` from now on waits.
    pub async fn prepare(port: u16, password: &str) -> Self {
        let config = config(port, "master", password, "culprit-held-statement");
        let mut holder = connect(&config, SessionKind::User).await.unwrap();
        batch(
            &mut holder,
            "EXEC sys.sp_getapplock @Resource=N'culprit-held-statement',@LockMode=N'Exclusive',@LockOwner=N'Session'",
        )
        .await;
        Self { holder, session: None }
    }

    /// Until the server says that the statement is at work.
    pub async fn until_it_runs(&mut self) {
        const WAITING: &str = "SELECT ISNULL(MAX(request_session_id),0) AS session FROM sys.dm_tran_locks \
                               WHERE resource_type='APPLICATION' AND request_status='WAIT'";
        self.session = Some(self.until(WAITING, |session| session > 0).await);
    }

    /// Let the statement end, and wait until the server has finished with it.
    pub async fn end(mut self) {
        let session = self.session.expect("the statement runs");
        batch(&mut self.holder, "EXEC sys.sp_releaseapplock @Resource=N'culprit-held-statement',@LockOwner=N'Session'")
            .await;
        let working = format!(
            "SELECT COUNT_BIG(*) AS session FROM sys.dm_exec_sessions WHERE session_id={session} AND status<>'sleeping'"
        );
        self.until(&working, |sessions| sessions == 0).await;
        self.holder.close().await.unwrap();
    }

    async fn until(&mut self, sql: &str, reached: impl Fn(i64) -> bool) -> i64 {
        let state = async {
            loop {
                let value = signed_integer(&query_one(&mut self.holder, sql).await.unwrap(), "session").unwrap();
                if reached(value) {
                    return value;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(30), state).await.expect("the server reaches the state")
    }
}
