//! Own the fixed XTP setup and retirement independently of the installed read-only capture.
use super::OwnedSourceFixture;
use crate::{
    SourceReadMetrics,
    read::{ReadError, ReadSession, integer, invalid_data, text},
    test_support::owned_case::until_cancelled,
};
use culprit_model::Result;
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_protocol::{CollectionBudget, SourceShutdown};
use culprit_read::cancellation::CollectionCancellation;

pub struct TableMemoryControl<'a> {
    reader: ReadSession,
    database: &'a str,
    table: String,
}

impl OwnedSourceFixture {
    pub fn table_memory_control(&self) -> Result<TableMemoryControl<'_>> {
        if std::env::var_os("CULPRIT_MSSQL_REPLICATION_EXPECT_ROLE").is_some()
            || std::env::var_os("CULPRIT_MSSQL_REPLICATION_EXPECT_GROUP").is_some()
        {
            return Err(invalid_data());
        }
        let budget = CollectionBudget {
            max_queries: 3,
            max_snapshot_rows: 1,
            page_rows: 1,
            page_bytes: 4096,
            total_bytes: 4096,
            statement_timeout_ms: 10_000,
            total_timeout_ms: 45_000,
            ..Default::default()
        };
        Ok(TableMemoryControl {
            reader: ReadSession::new(self.pool.clone(), budget),
            database: &self.database,
            table: format!("culprit_table_memory_{}", std::process::id()),
        })
    }
}

impl TableMemoryControl<'_> {
    pub async fn create(&mut self, cancellation: &CollectionCancellation) -> Result<MssqlObjectIdentity> {
        let table = self.table.as_str();
        // Positive nonce admission above owns this new catalog/filegroup/container. No existing filegroup is reused.
        let sql = format!(
            r#"IF CONVERT(int,SERVERPROPERTY('ProductMajorVersion'))<16 OR ISNULL(CONVERT(int,SERVERPROPERTY('IsXTPSupported')),0)<>1
 THROW 51000,'owned XTP environment unsupported',1;
IF OBJECT_ID(N'dbo.{table}',N'U') IS NOT NULL OR EXISTS(SELECT 1 FROM sys.filegroups WHERE type=N'FX')
 THROW 51000,'owned XTP setup must be fresh',1;
ALTER DATABASE [{database}] ADD FILEGROUP [culprit_owned_table_memory] CONTAINS MEMORY_OPTIMIZED_DATA;
ALTER DATABASE [{database}] ADD FILE(NAME=N'{database}_table_memory',FILENAME=N'/var/opt/mssql/data/{database}_table_memory') TO FILEGROUP [culprit_owned_table_memory];
CREATE TABLE dbo.[{table}](id int NOT NULL PRIMARY KEY NONCLUSTERED,payload int NULL) WITH(MEMORY_OPTIMIZED=ON,DURABILITY=SCHEMA_ONLY);
INSERT dbo.[{table}] VALUES(1,10),(2,20);
{identity}"#,
            database = self.database,
            identity = identity_sql(table)
        );
        command_target(&mut self.reader, cancellation, &sql).await
    }

    pub async fn recreate(&mut self, cancellation: &CollectionCancellation) -> Result<MssqlObjectIdentity> {
        let table = self.table.as_str();
        let sql = format!(
            "DROP TABLE dbo.[{table}]; CREATE TABLE dbo.[{table}](id int NOT NULL PRIMARY KEY NONCLUSTERED,payload int NULL) WITH(MEMORY_OPTIMIZED=ON,DURABILITY=SCHEMA_ONLY); INSERT dbo.[{table}] VALUES(1,10),(2,20); {}",
            identity_sql(table),
        );
        command_target(&mut self.reader, cancellation, &sql).await
    }

    pub async fn remove(&mut self, cancellation: &CollectionCancellation) -> Result<()> {
        until_cancelled(cancellation, async {
            self.reader
                .query(&format!("DROP TABLE dbo.[{}]", self.table), vec![], 1)
                .await
                .map_err(ReadError::into_error)
        })
        .await?;
        Ok(())
    }

    pub async fn close(mut self) -> (SourceShutdown, u32, Option<SourceReadMetrics>) {
        let shutdown = self.reader.close().await;
        (shutdown, self.reader.queries(), self.reader.source_metrics())
    }
}

fn identity_sql(table: &str) -> String {
    format!(
        "SELECT /* culprit fixture exact owned table */ DB_ID() AS database_id,object_id,CONVERT(varchar(40),create_date,126) AS created_without_offset FROM sys.tables WHERE object_id=OBJECT_ID(N'dbo.{table}',N'U') AND is_memory_optimized=1"
    )
}
async fn command_target(
    command: &mut ReadSession,
    cancellation: &CollectionCancellation,
    sql: &str,
) -> Result<MssqlObjectIdentity> {
    let rows =
        until_cancelled(cancellation, async { command.query(sql, vec![], 1).await.map_err(ReadError::into_error) })
            .await?;
    let [row] = rows.as_slice() else {
        return Err(invalid_data());
    };
    Ok(MssqlObjectIdentity {
        database_id: integer(row, "database_id")?.try_into().map_err(|_| invalid_data())?,
        object_id: integer(row, "object_id")?.try_into().map_err(|_| invalid_data())?,
        created_without_offset: crate::sql_time::native_time(&text(row, "created_without_offset")?)?,
    })
}
