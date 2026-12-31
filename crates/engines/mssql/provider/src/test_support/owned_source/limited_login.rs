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
pub(crate) const LOGIN: &str = "smoke_reader";
const HELD: &str = "SELECT /* culprit fixture */
 CASE WHEN ISNULL(HAS_PERMS_BY_NAME(NULL,NULL,'VIEW SERVER PERFORMANCE STATE'),HAS_PERMS_BY_NAME(NULL,NULL,'VIEW SERVER STATE'))=1
 THEN 1 ELSE 0 END AS server_state,
 CASE WHEN HAS_PERMS_BY_NAME(NULL,NULL,'VIEW ANY DATABASE')=1 THEN 1 ELSE 0 END AS database_names,
 CASE WHEN HAS_PERMS_BY_NAME(DB_NAME(),'DATABASE','VIEW DEFINITION')=1 THEN 1 ELSE 0 END AS definitions,
 CASE WHEN HAS_PERMS_BY_NAME(NULL,NULL,'ALTER ANY DATABASE')=1 THEN 1 ELSE 0 END AS changes_databases,
 CASE WHEN IS_SRVROLEMEMBER('sysadmin')=1 THEN 1 ELSE 0 END AS administrator";

/// What an administrator changes about the login.
#[derive(Clone, Copy, Debug)]
pub enum LoginChange {
    /// What `docs/providers/mssql.md` asks of a login that monitors a server.
    LetMonitor,
    HideDatabaseNames,
    /// The login is as the fixture made it.
    TakeBack,
    /// What the same page asks of a login on Azure SQL Database: rights on its own database, and none on the server.
    LetReadItsDatabase,
    /// The same as [`Self::TakeBack`] after that one. A server before SQL Server 2022 doesn't know the rights there.
    TakeBackItsDatabase,
}

/// After [`LoginChange::LetReadItsDatabase`].
pub const ON_ITS_DATABASE: [&str; 2] = ["VIEW DATABASE STATE", "SHOWPLAN"];

/// The same connection for the restricted login instead of the administrator.
pub(crate) fn signs_in(mut connection: tiberius::Config) -> tiberius::Config {
    let of_the_fixture = |name| std::env::var(name).expect("the restricted login of the fixture");
    connection.authentication(tiberius::AuthMethod::sql_server(
        of_the_fixture("CULPRIT_SMOKE_LIMITED_USER"),
        of_the_fixture("CULPRIT_SMOKE_LIMITED_PASSWORD"),
    ));
    connection
}

impl LoginChange {
    /// Only a session in master can change what a login may do on the server.
    fn database(self, fixture: &OwnedSourceFixture) -> &str {
        match self {
            Self::LetMonitor | Self::HideDatabaseNames | Self::TakeBack => "master",
            Self::LetReadItsDatabase | Self::TakeBackItsDatabase => &fixture.database,
        }
    }

    pub(crate) fn sql(self) -> String {
        let on_its_database = ON_ITS_DATABASE.join(",");
        let change = match self {
            Self::LetMonitor => on_the_server("GRANT", "TO"),
            Self::HideDatabaseNames => "DENY VIEW ANY DATABASE TO smoke_reader".into(),
            Self::TakeBack => {
                format!("{}; REVOKE VIEW ANY DATABASE FROM smoke_reader", on_the_server("REVOKE", "FROM"))
            }
            Self::LetReadItsDatabase => format!("GRANT {on_its_database} TO smoke_reader"),
            Self::TakeBackItsDatabase => format!("REVOKE {on_its_database} FROM smoke_reader"),
        };
        format!("/* culprit fixture */ {change};")
    }
}

/// SQL Server 2022 split the smaller right off. An older one doesn't know it, and refuses the statement.
fn on_the_server(change: &str, preposition: &str) -> String {
    format!(
        "DECLARE @right nvarchar(60)=N'VIEW SERVER STATE'; \
         IF EXISTS(SELECT 1 FROM sys.fn_builtin_permissions(N'SERVER') \
          WHERE permission_name=N'VIEW SERVER PERFORMANCE STATE') SET @right=N'VIEW SERVER PERFORMANCE STATE'; \
         EXEC(N'{change} '+@right+N' {preposition} smoke_reader')"
    )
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
    /// After [`LoginChange::LetReadItsDatabase`].
    pub const READS_ITS_DATABASE: Self = Self { server_state: false, ..Self::MONITORS };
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
        let administrator =
            self.fixture.connection_config(change.database(self.fixture), "limited-login-fixture-control");
        let mut client = connect(&administrator, SessionKind::User).await?;
        verify_owned_source(&mut client).await?;
        client.simple_query(&change.sql()).await.map_err(map_error)?.into_results().await.map_err(map_error)?;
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
