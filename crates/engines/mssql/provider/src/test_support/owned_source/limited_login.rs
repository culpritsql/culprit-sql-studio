//! The login of the owned fixture that may only read one table. A test gives it the rights of a login that monitors.
use super::{OwnedSourceFixture, verify_owned_source};
use crate::{
    MssqlProvider,
    conn::{Pool, SessionKind, map_error},
    read::{boolean, invalid_data, one},
    test_support::connect,
};
use culprit_model::Result;
use std::sync::Arc;

/// `dev/smoke-providers.py` creates it on every fixture.
const LOGIN: &str = "smoke_reader";
const HELD: &str = "SELECT /* culprit fixture */
 CASE WHEN HAS_PERMS_BY_NAME(NULL,NULL,'VIEW SERVER PERFORMANCE STATE')=1 THEN 1 ELSE 0 END AS server_state,
 CASE WHEN HAS_PERMS_BY_NAME(NULL,NULL,'VIEW ANY DATABASE')=1 THEN 1 ELSE 0 END AS database_names,
 CASE WHEN HAS_PERMS_BY_NAME(DB_NAME(),'DATABASE','VIEW DEFINITION')=1 THEN 1 ELSE 0 END AS definitions,
 CASE WHEN HAS_PERMS_BY_NAME(NULL,NULL,'ALTER ANY DATABASE')=1 THEN 1 ELSE 0 END AS changes_databases,
 CASE WHEN IS_SRVROLEMEMBER('sysadmin')=1 THEN 1 ELSE 0 END AS administrator";

/// What an administrator changes about the login.
#[derive(Clone, Copy, Debug)]
pub enum LoginChange {
    /// What `docs/providers/mssql.md` asks of a login that monitors a server since SQL Server 2022.
    LetMonitor,
    HideDatabaseNames,
    /// The login is as the fixture made it.
    TakeBack,
}

impl LoginChange {
    const fn sql(self) -> &'static str {
        match self {
            Self::LetMonitor => "/* culprit fixture */ GRANT VIEW SERVER PERFORMANCE STATE TO smoke_reader;",
            Self::HideDatabaseNames => "/* culprit fixture */ DENY VIEW ANY DATABASE TO smoke_reader;",
            Self::TakeBack => {
                "/* culprit fixture */ REVOKE VIEW SERVER PERFORMANCE STATE FROM smoke_reader; \
                 REVOKE VIEW ANY DATABASE FROM smoke_reader;"
            }
        }
    }
}

/// What the server says that the login may do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeldRights {
    pub server_state: bool,
    pub database_names: bool,
    /// VIEW DEFINITION on the database that the login reads.
    pub definitions: bool,
    pub changes_databases: bool,
    pub administrator: bool,
}

impl HeldRights {
    /// After [`LoginChange::LetMonitor`].
    pub const MONITORS: Self = Self {
        server_state: true,
        database_names: true,
        definitions: false,
        changes_databases: false,
        administrator: false,
    };
}

pub struct LimitedLogin<'a> {
    fixture: &'a OwnedSourceFixture,
    pool: Arc<Pool>,
}

impl OwnedSourceFixture {
    pub fn limited_login(&self) -> Result<LimitedLogin<'_>> {
        if std::env::var("CULPRIT_SMOKE_LIMITED_USER").as_deref() != Ok(LOGIN) {
            return Err(invalid_data());
        }
        Ok(LimitedLogin { fixture: self, pool: self.limited_pool("culprit-limited-login") })
    }
}

impl LimitedLogin<'_> {
    pub async fn change(&self, change: LoginChange) -> Result<()> {
        // Only a session in master can change what a login may do on the server.
        let administrator = self.fixture.connection_config("master", "limited-login-fixture-control");
        let mut client = connect(&administrator, SessionKind::User).await?;
        verify_owned_source(&mut client).await?;
        client.simple_query(change.sql()).await.map_err(map_error)?.into_results().await.map_err(map_error)?;
        Ok(())
    }

    pub async fn held(&self) -> Result<HeldRights> {
        self.pool
            .observe(|reader| {
                Box::pin(async move {
                    let row = one(reader, HELD).await?;
                    Ok(HeldRights {
                        server_state: boolean(&row, "server_state")?,
                        database_names: boolean(&row, "database_names")?,
                        definitions: boolean(&row, "definitions")?,
                        changes_databases: boolean(&row, "changes_databases")?,
                        administrator: boolean(&row, "administrator")?,
                    })
                })
            })
            .await
    }

    /// The same database, read by this login.
    pub fn provider(&self) -> MssqlProvider {
        MssqlProvider { pool: self.pool.clone(), ..self.fixture.provider() }
    }
}
