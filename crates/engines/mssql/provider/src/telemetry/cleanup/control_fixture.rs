//! Native control sessions for the nonce-owned version-store intervention.
use crate::{
    conn::{MsClient, Pool, SessionKind},
    read::{invalid_data, text},
    test_support::{OwnedSourceFixture, config, verify_owned_source},
};
use culprit_model::{NativeActivityIdentity, Result};
use culprit_mssql_knowledge::operations::transactions::MssqlCleanupTransaction;
use serde_json::json;
use std::{sync::Arc, time::Duration};

const ROWS: u32 = 256;
const UPDATED_ROWS: u32 = ROWS - 2;
const FIXTURE_STATEMENT_TIMEOUT: Duration = Duration::from_secs(5);
const ACTOR_IDENTITY: &str = r#"SELECT /* culprit fixture */
 CONVERT(varchar(16),s.session_id) AS session_id,
 CONVERT(varchar(40),CAST(s.login_time AS datetime2),126) AS session_generation,
 CONVERT(varchar(20),tx.transaction_id) AS transaction_id,
 CONVERT(varchar(40),CAST(tx.transaction_begin_time AS datetime2),126) AS transaction_generation
 FROM sys.dm_exec_sessions s
 JOIN sys.dm_tran_session_transactions st ON st.session_id=s.session_id
 JOIN sys.dm_tran_active_transactions tx ON tx.transaction_id=st.transaction_id
 WHERE s.session_id=@@SPID"#;

pub struct CleanupActor {
    pub session: NativeActivityIdentity,
    pub transaction: NativeActivityIdentity,
}
impl CleanupActor {
    async fn read(client: &mut MsClient) -> Result<Self> {
        let rows = crate::conn::query(client, ACTOR_IDENTITY).await.map_err(crate::conn::map_error)?;
        let [row] = rows.as_slice() else {
            return Err(invalid_data());
        };
        let actor = Self {
            session: NativeActivityIdentity {
                id: text(row, "session_id")?,
                generation: crate::sql_time::native_time(&text(row, "session_generation")?)?,
            },
            transaction: NativeActivityIdentity {
                id: text(row, "transaction_id")?,
                generation: crate::sql_time::native_time(&text(row, "transaction_generation")?)?,
            },
        };
        if !actor.session.is_valid() || !actor.transaction.is_valid() {
            return Err(invalid_data());
        }
        Ok(actor)
    }
    pub fn matches(&self, row: &MssqlCleanupTransaction) -> bool {
        self.session == row.session && self.transaction == row.transaction
    }
}

pub struct CleanupFixture {
    admission: OwnedSourceFixture,
    database: String,
    admin: Option<MsClient>,
    generator: Option<MsClient>,
    protector: Option<MsClient>,
    fixture_queries: u32,
    fixture_session_setups: u32,
    fixture_connect_attempts: u32,
}
impl CleanupFixture {
    async fn connect(&mut self, database: &str, label: &str) -> Result<MsClient> {
        let mut options = config(self.admission.port, database, self.admission.password().expose_secret(), label);
        options.command_timeout(Some(FIXTURE_STATEMENT_TIMEOUT));
        self.fixture_connect_attempts += 1;
        let client = crate::test_support::connect(&options, SessionKind::User).await?;
        self.fixture_session_setups += 1;
        Ok(client)
    }
    pub async fn setup(&mut self) -> Result<()> {
        self.admin = Some(self.connect("master", "cleanup-intervention-setup").await?);
        self.fixture_queries += 1;
        verify_owned_source(self.admin.as_mut().ok_or_else(invalid_data)?).await?;
        let sql = format!(
            "CREATE DATABASE [{db}];ALTER DATABASE [{db}] SET ALLOW_SNAPSHOT_ISOLATION ON;ALTER DATABASE [{db}] SET ACCELERATED_DATABASE_RECOVERY=OFF",
            db = self.database,
        );
        self.admin_batch(&sql).await?;
        let sql = format!(
            r#"USE [{db}];SET LOCK_TIMEOUT 1000;
 CREATE TABLE dbo.cleanup_fixture(id int NOT NULL PRIMARY KEY,n int NOT NULL,pad char(512) NOT NULL);
 WITH n(i) AS (SELECT i FROM (VALUES(0),(1),(2),(3),(4),(5),(6),(7),(8),(9),(10),(11),(12),(13),(14),(15)) v(i))
 INSERT dbo.cleanup_fixture SELECT a.i*16+b.i,0,REPLICATE('x',512) FROM n a CROSS JOIN n b;
 IF @@ROWCOUNT<>{rows} THROW 51000,'owned seed quota incomplete',1"#,
            db = self.database,
            rows = ROWS
        );
        self.admin_batch(&sql).await?;
        let database = self.database.clone();
        self.generator = Some(self.connect(&database, "cleanup-generator").await?);
        self.protector = Some(self.connect(&database, "cleanup-protector").await?);
        Ok(())
    }
    async fn admin_batch(&mut self, sql: &str) -> Result<()> {
        self.fixture_queries += 1;
        batch(self.admin.as_mut().ok_or_else(invalid_data)?, sql).await
    }
    async fn generator_batch(&mut self, sql: &str) -> Result<()> {
        self.fixture_queries += 1;
        batch(self.generator.as_mut().ok_or_else(invalid_data)?, sql).await
    }
    async fn protector_batch(&mut self, sql: &str) -> Result<()> {
        self.fixture_queries += 1;
        batch(self.protector.as_mut().ok_or_else(invalid_data)?, sql).await
    }
    pub async fn cleanup(&mut self) -> Result<()> {
        // Attempt every original actor close even if one close fails. Only this nonce-owned database
        // may then be removed; an actor/close error still fails the native case.
        let mut first_error = None;
        for client in [self.generator.take(), self.protector.take(), self.admin.take()].into_iter().flatten() {
            if let Err(error) = client.close().await {
                first_error.get_or_insert_with(|| crate::conn::map_error(error));
            }
        }
        let operation = async {
            self.admin = Some(self.connect("master", "cleanup-intervention-teardown").await?);
            self.fixture_queries += 1;
            verify_owned_source(self.admin.as_mut().ok_or_else(invalid_data)?).await?;
            let sql = format!(
                "IF DB_ID(N'{db}') IS NOT NULL BEGIN ALTER DATABASE [{db}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE;DROP DATABASE [{db}];END",
                db = self.database
            );
            self.admin_batch(&sql).await
        }.await;
        if let Err(error) = operation {
            first_error.get_or_insert(error);
        }
        // Verification/drop errors never bypass settlement of this same retained teardown admin.
        if let Some(admin) = self.admin.take()
            && let Err(error) = admin.close().await
        {
            first_error.get_or_insert_with(|| crate::conn::map_error(error));
        }
        first_error.map_or(Ok(()), Err)
    }
}
async fn batch(client: &mut MsClient, sql: &str) -> Result<()> {
    client
        .simple_query(sql)
        .await
        .map_err(crate::conn::map_error)?
        .into_results()
        .await
        .map_err(crate::conn::map_error)?;
    Ok(())
}
// These are fixture-only, completed-task session totals. The production TaskSpace reader remains unchanged.
// https://learn.microsoft.com/en-us/sql/relational-databases/system-dynamic-management-objects/sys-dm-db-session-space-usage-transact-sql
const COMPLETED_SESSION_SPACE: &str = r#"SELECT /* culprit fixture */
 CONVERT(varchar(40),SYSUTCDATETIME(),127)+'Z' AS observed_at,
 CONVERT(varchar(16),s.session_id) AS session_id,
 CONVERT(varchar(40),CAST(s.login_time AS datetime2),126) AS session_generation,
 su.database_id,su.user_objects_alloc_page_count,su.user_objects_dealloc_page_count,
 su.internal_objects_alloc_page_count,su.internal_objects_dealloc_page_count,
 CASE WHEN OBJECT_ID(N'tempdb..#cleanup_ordinary_temp') IS NOT NULL THEN 1 ELSE 0 END AS local_object_present
 FROM sys.dm_db_session_space_usage su
 JOIN sys.dm_exec_sessions s ON s.session_id=su.session_id
 WHERE su.session_id=@@SPID AND su.database_id=2"#;

pub struct CleanupControlWork {
    pub queries: u32,
    pub session_setups: u32,
    pub connect_attempts: u32,
}

impl CleanupFixture {
    pub async fn open() -> Result<Self> {
        let admission = OwnedSourceFixture::open("cleanup-intervention-admission").await?;
        let database = format!("{}_cleanup_{}", admission.database, std::process::id());
        Ok(Self {
            admission,
            database,
            admin: None,
            generator: None,
            protector: None,
            fixture_queries: 0,
            fixture_session_setups: 0,
            fixture_connect_attempts: 0,
        })
    }

    pub fn work(&self) -> CleanupControlWork {
        CleanupControlWork {
            queries: self.fixture_queries,
            session_setups: self.fixture_session_setups,
            connect_attempts: self.fixture_connect_attempts,
        }
    }

    pub fn provider(&self) -> crate::MssqlProvider {
        // The initialized database is distinct from the original ownership baseline.
        let pool = Arc::new(Pool::new(
            config(self.admission.port, &self.database, self.admission.password().expose_secret(), "culprit"),
            None,
        ));
        crate::MssqlProvider {
            endpoint_host: "127.0.0.1".into(),
            endpoint_port: self.admission.port,
            environment: culprit_model::Environment::Development,
            pool,
        }
    }

    pub async fn begin_generation(&mut self) -> Result<()> {
        self.generator_batch("SET LOCK_TIMEOUT 1000;BEGIN TRAN;UPDATE dbo.cleanup_fixture SET n=1 WHERE id=0;IF @@ROWCOUNT<>1 THROW 51000,'generator quota incomplete',1").await
    }

    pub async fn begin_protection(&mut self) -> Result<()> {
        self.protector_batch("SET LOCK_TIMEOUT 1000;SET TRANSACTION ISOLATION LEVEL SNAPSHOT;BEGIN TRAN;SELECT n FROM dbo.cleanup_fixture WHERE id=255").await
    }

    pub async fn begin_readonly_snapshot(&mut self) -> Result<()> {
        self.protector_batch("SELECT n FROM dbo.cleanup_fixture WHERE id=255").await?;
        self.protector_batch(
            "SET TRANSACTION ISOLATION LEVEL SNAPSHOT;BEGIN TRAN;SELECT n FROM dbo.cleanup_fixture WHERE id=255",
        )
        .await
    }

    pub async fn generator(&mut self) -> Result<CleanupActor> {
        self.fixture_queries += 1;
        CleanupActor::read(self.generator.as_mut().ok_or_else(invalid_data)?).await
    }

    pub async fn protector(&mut self) -> Result<CleanupActor> {
        self.fixture_queries += 1;
        CleanupActor::read(self.protector.as_mut().ok_or_else(invalid_data)?).await
    }

    pub async fn finish_generation(&mut self) -> Result<()> {
        self.generator_batch("COMMIT").await
    }

    pub async fn finish_protection(&mut self) -> Result<()> {
        self.protector_batch("COMMIT").await
    }

    pub async fn update_protected_rows(&mut self) -> Result<u32> {
        self.generator_batch(&format!("UPDATE dbo.cleanup_fixture SET n=1,pad=REPLICATE('y',512) WHERE id BETWEEN 1 AND 254;IF @@ROWCOUNT<>{UPDATED_ROWS} THROW 51000,'generator quota incomplete',1")).await?;
        Ok(UPDATED_ROWS)
    }

    pub async fn require_protected_snapshot(&mut self) -> Result<()> {
        self.protector_batch("IF EXISTS(SELECT 1 FROM dbo.cleanup_fixture WHERE id BETWEEN 1 AND 254 AND n<>0) THROW 51000,'original snapshot lost its earlier row versions',1").await
    }

    pub async fn drop_ordinary_temp(&mut self) -> Result<()> {
        self.generator_batch("DROP TABLE #cleanup_ordinary_temp").await
    }

    pub async fn allocate_ordinary_temp(&mut self) -> Result<serde_json::Value> {
        self.generator_batch("CREATE TABLE #cleanup_ordinary_temp(id int NOT NULL,pad char(512) NOT NULL);INSERT #cleanup_ordinary_temp SELECT id,pad FROM dbo.cleanup_fixture;IF @@ROWCOUNT<>256 THROW 51000,'ordinary temp quota incomplete',1").await?;
        self.fixture_queries += 1;
        let rows = crate::conn::query(self.generator.as_mut().ok_or_else(invalid_data)?, COMPLETED_SESSION_SPACE)
            .await
            .map_err(crate::conn::map_error)?;
        let [native] = rows.as_slice() else { return Err(invalid_data()) };
        let session = NativeActivityIdentity {
            id: text(native, "session_id")?,
            generation: crate::sql_time::native_time(&text(native, "session_generation")?)?,
        };
        assert!(session.is_valid());
        assert_eq!(crate::read::integer(native, "database_id")?, 2);
        assert!(crate::read::boolean(native, "local_object_present")?);
        let allocated = crate::read::optional_counter(native, "user_objects_alloc_page_count")?
            .expect("known native completed-session user allocation");
        assert!(allocated.parse::<u64>().is_ok_and(|pages| pages > 0));
        let observed_at = culprit_model::time::canonical_time(&text(native, "observed_at")?)?;
        Ok(json!({
            "session":session,
            "observed_at":observed_at,
            "native_database_id":2,
            "user_allocated_pages":allocated,
            "user_deallocated_pages":crate::read::optional_counter(native,"user_objects_dealloc_page_count")?,
            "internal_allocated_pages":crate::read::optional_counter(native,"internal_objects_alloc_page_count")?,
            "internal_deallocated_pages":crate::read::optional_counter(native,"internal_objects_dealloc_page_count")?,
            "local_object_present":true,
            "population":"completed-task-session-totals",
            "footprint_or_allocating_statement_established":false,
        }))
    }
}
