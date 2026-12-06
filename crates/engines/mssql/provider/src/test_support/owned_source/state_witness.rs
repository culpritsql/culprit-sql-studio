//! Independent bounded native witnesses for the installed operational archive tests.
use super::OwnedSourceFixture;
use crate::read::{ReadSession, integer};
use culprit_model::{Result, SharedResourceIdentity};
use culprit_protocol::{CollectionBudget, SourceShutdown};

impl OwnedSourceFixture {
    pub fn master_provider(&self) -> crate::MssqlProvider {
        let config = self.connection_config("master", "culprit");
        crate::MssqlProvider {
            endpoint_host: "127.0.0.1".into(),
            endpoint_port: self.port,
            environment: culprit_model::Environment::Development,
            pool: std::sync::Arc::new(crate::Pool::new(config, None)),
        }
    }

    pub async fn tempdb_metadata_memory_optimized(&self) -> Result<Option<bool>> {
        self.pool
            .observe(|reader| {
                Box::pin(async move {
                    let row = crate::read::one(
                        reader,
                        "SELECT /* culprit */ CONVERT(int,SERVERPROPERTY('IsTempDbMetadataMemoryOptimized')) AS metadata_enabled",
                    )
                    .await?;
                    crate::read::optional_boolean(&row, "metadata_enabled")
                })
            })
            .await
    }

    pub async fn read_application_instance(&self) -> Result<(SharedResourceIdentity, u32, SourceShutdown)> {
        let mut reader = Box::new(ReadSession::application(self.pool.clone()));
        let observed = Box::pin(crate::instance::read(reader.as_mut())).await;
        let queries = reader.queries();
        let shutdown = reader.close().await;
        let (owner, _) = culprit_protocol::confirm_shutdown(shutdown, observed)?;
        Ok((owner.identity, queries, shutdown))
    }
}

const FILE_ORACLE: &str = r#"SELECT /* culprit fixture */ DB_ID() AS database_id,
 CAST(SERVERPROPERTY('ProductMajorVersion') AS int) AS major,
 SUM(CASE WHEN type=0 THEN CONVERT(bigint,1) ELSE CONVERT(bigint,0) END) AS data_files,
 SUM(CASE WHEN type=1 THEN CONVERT(bigint,1) ELSE CONVERT(bigint,0) END) AS log_files,
 SUM(CASE WHEN type=0 THEN CONVERT(bigint,size)*8192 ELSE CONVERT(bigint,0) END) AS data_bytes,
 SUM(CASE WHEN type=1 THEN CONVERT(bigint,size)*8192 ELSE CONVERT(bigint,0) END) AS log_catalog_bytes
 FROM sys.database_files OPTION(MAXDOP 1)"#;
pub struct FileOracle {
    pub database_id: String,
    pub major: u32,
    pub data_files: u32,
    pub log_files: u32,
    pub data_bytes: String,
    pub log_catalog_bytes: String,
}
impl OwnedSourceFixture {
    pub async fn file_oracle(&self) -> FileOracle {
        let mut reader = Box::new(
            ReadSession::collection(
                self.pool.clone(),
                CollectionBudget {
                    max_queries: 2,
                    max_snapshot_rows: 1,
                    page_rows: 1,
                    page_bytes: 8192,
                    total_bytes: 8192,
                    statement_timeout_ms: 1000,
                    total_timeout_ms: 5000,
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        let result = Box::pin(reader.query(FILE_ORACLE, vec![], 1)).await;
        let queries = reader.queries();
        let shutdown = Box::pin(reader.close()).await;
        assert_eq!(shutdown, SourceShutdown::Quiescent);
        assert_eq!(queries, 1, "the fixture oracle has its own reader1 + SET1 allowance");
        let rows = result.unwrap();
        let [row] = rows.as_slice() else { panic!("one native selected-database file oracle") };
        let unsigned = |name| u32::try_from(integer(row, name).unwrap()).unwrap();
        FileOracle {
            database_id: integer(row, "database_id").unwrap().to_string(),
            major: unsigned("major"),
            data_files: unsigned("data_files"),
            log_files: unsigned("log_files"),
            data_bytes: integer(row, "data_bytes").unwrap().to_string(),
            log_catalog_bytes: integer(row, "log_catalog_bytes").unwrap().to_string(),
        }
    }
}
