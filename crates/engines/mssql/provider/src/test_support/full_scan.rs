//! Disposable loopback database fixture for full-scan driver and Workspace qualification.
use crate::{
    MssqlProvider,
    conn::{MsClient, Pool, SessionKind},
    test_support::{batch, config, query_store_ready},
};
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

pub struct FullScanFixture {
    port: u16,
    #[cfg(test)]
    password: String,
    database: String,
    admin: MsClient,
    pool: Arc<Pool>,
    app: MsClient,
}

impl FullScanFixture {
    pub async fn open() -> Self {
        let port = std::env::var("CULPRIT_MSSQL_SOURCE_TEST_PORT").unwrap().parse::<u16>().unwrap();
        let password = std::env::var("CULPRIT_MSSQL_SOURCE_TEST_PASSWORD").unwrap();
        let master = Arc::new(Pool::new(config(port, "master", &password, "culprit"), None));
        let mut admin = master.connect(SessionKind::User).await.unwrap();
        let database = format!("culprit_scan_{}", SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis());
        batch(
            &mut admin,
            &format!(
                "CREATE DATABASE [{database}]; ALTER DATABASE [{database}] SET QUERY_STORE=ON (OPERATION_MODE=READ_WRITE,QUERY_CAPTURE_MODE=ALL);"
            ),
        )
        .await;
        let pool = Arc::new(Pool::new(config(port, &database, &password, "culprit"), None));
        let mut app = pool.connect(SessionKind::User).await.unwrap();
        batch(&mut app, "ALTER DATABASE SCOPED CONFIGURATION SET LAST_QUERY_PLAN_STATS=ON").await;
        batch(
            &mut app,
            "CREATE TABLE dbo.scan_fixture(id int PRIMARY KEY,payload varchar(200) NOT NULL); INSERT dbo.scan_fixture VALUES(1,'a'),(2,'b');",
        )
        .await;
        query_store_ready(&mut app).await;
        batch(
            &mut app,
            "SELECT SUM(id) AS scan_workload_canary FROM dbo.scan_fixture; EXEC sys.sp_query_store_flush_db;",
        )
        .await;
        Self {
            port,
            #[cfg(test)]
            password,
            database,
            admin,
            pool,
            app,
        }
    }

    pub async fn seed_catalog(&mut self) {
        let app = &mut self.app;
        batch(app, "DECLARE @first datetime2(7)=CONVERT(datetime2(7),'2026-11-10T00:00:00.1234567',126),@second datetime2(7)=CONVERT(datetime2(7),'2026-11-11T00:00:00.1234567',126); CREATE PARTITION FUNCTION culprit_date_pf(datetime2(7)) AS RANGE RIGHT FOR VALUES(@first,@second); CREATE PARTITION SCHEME culprit_date_ps AS PARTITION culprit_date_pf ALL TO([PRIMARY]); CREATE TABLE dbo.partition_date_fixture(id int,at datetime2(7)) ON culprit_date_ps(at); CREATE INDEX ix_partition_date_fixture ON dbo.partition_date_fixture(at) ON culprit_date_ps(at); INSERT dbo.partition_date_fixture VALUES(1,NULL),(2,'2035-01-01');").await;
        batch(app, "CREATE PARTITION FUNCTION culprit_left_pf(int) AS RANGE LEFT FOR VALUES(NULL,10,20); CREATE PARTITION SCHEME culprit_left_ps AS PARTITION culprit_left_pf ALL TO([PRIMARY]); CREATE TABLE dbo.partition_left_fixture(id int) ON culprit_left_ps(id);").await;
        batch(app, "CREATE PARTITION FUNCTION culprit_empty_pf(int) AS RANGE RIGHT FOR VALUES(1); ALTER PARTITION FUNCTION culprit_empty_pf() MERGE RANGE(1); CREATE PARTITION SCHEME culprit_empty_ps AS PARTITION culprit_empty_pf ALL TO([PRIMARY]); CREATE TABLE dbo.partition_empty_fixture(id int) ON culprit_empty_ps(id);").await;
        batch(
            app,
            "CREATE TRIGGER dbo.[audit:fixture] ON dbo.scan_fixture AFTER INSERT,UPDATE AS BEGIN SET NOCOUNT ON; END",
        )
        .await;
        batch(
            app,
            "CREATE TRIGGER dbo.disabled_trigger_fixture ON dbo.scan_fixture AFTER DELETE AS BEGIN SET NOCOUNT ON; END",
        )
        .await;
        batch(app, "DISABLE TRIGGER dbo.disabled_trigger_fixture ON dbo.scan_fixture").await;
        batch(app, "CREATE VIEW dbo.trigger_view_fixture AS SELECT id FROM dbo.scan_fixture").await;
        batch(app, "CREATE TRIGGER dbo.view_trigger_fixture ON dbo.trigger_view_fixture INSTEAD OF INSERT AS BEGIN SET NOCOUNT ON; END").await;
        batch(
            app,
            "CREATE TABLE dbo.storage_fixture(id int PRIMARY KEY,a varchar(6000),b varchar(6000),large_value varchar(max));
     INSERT dbo.storage_fixture VALUES(1,REPLICATE('a',5000),REPLICATE('b',5000),REPLICATE(CAST('c' AS varchar(max)),12000)),(2,REPLICATE('d',5000),REPLICATE('e',5000),REPLICATE(CAST('f' AS varchar(max)),12000));
     CREATE INDEX ix_storage_fixture ON dbo.storage_fixture(id) INCLUDE(a);
     CREATE TABLE dbo.columnstore_fixture(id int,amount int);
     INSERT dbo.columnstore_fixture VALUES(1,100),(2,200);
     CREATE CLUSTERED COLUMNSTORE INDEX cc_fixture ON dbo.columnstore_fixture;",
        )
        .await;
        batch(
            app,
            "CREATE TABLE dbo.fk_parent_fixture([first] int,[other] int,PRIMARY KEY([first],[other]));
     CREATE TABLE dbo.fk_child_fixture([second] int,[parent\u{1f}key] int,
       CONSTRAINT FK_fixture_child_parent FOREIGN KEY([parent\u{1f}key],[second]) REFERENCES dbo.fk_parent_fixture([first],[other]) ON DELETE CASCADE);
     ALTER TABLE dbo.fk_child_fixture NOCHECK CONSTRAINT FK_fixture_child_parent;",
        )
        .await;
        batch(
            app,
            "CREATE INDEX ix_unusual_column_fixture ON dbo.fk_child_fixture([parent\u{1f}key] DESC) INCLUDE(second);
     CREATE TABLE dbo.spatial_fixture(id int PRIMARY KEY,shape geometry);
     CREATE SPATIAL INDEX ix_spatial_fixture ON dbo.spatial_fixture(shape) USING GEOMETRY_GRID WITH(BOUNDING_BOX=(-10,-10,10,10));",
        )
        .await;
        batch(
            app,
            "CREATE TABLE dbo.column_definition_fixture(id int IDENTITY PRIMARY KEY,owner nvarchar(40) NOT NULL DEFAULT N'fixture-secret',amount decimal(12,2),adjusted AS (amount+1) PERSISTED,CONSTRAINT ck_amount_fixture CHECK(amount>=0));
     INSERT dbo.column_definition_fixture(amount) VALUES(1),(2);
     CREATE STATISTICS stats_amount_fixture ON dbo.column_definition_fixture(amount);
     UPDATE STATISTICS dbo.column_definition_fixture WITH FULLSCAN;
     ALTER TABLE dbo.column_definition_fixture NOCHECK CONSTRAINT ck_amount_fixture;
     CREATE USER catalog_viewer WITHOUT LOGIN; GRANT VIEW DEFINITION TO catalog_viewer;",
        )
        .await;
        batch(
            app,
            "CREATE TABLE dbo.missing_index_fixture(id int IDENTITY PRIMARY KEY,[tenant]]id] int,payload varchar(200));
     INSERT dbo.missing_index_fixture([tenant]]id],payload) SELECT TOP(10000) ROW_NUMBER() OVER(ORDER BY (SELECT NULL))%100,REPLICATE('x',200) FROM sys.all_objects a CROSS JOIN sys.all_objects b;
     SELECT mf.payload,f.payload FROM dbo.missing_index_fixture mf JOIN dbo.scan_fixture f ON f.id=mf.[tenant]]id] WHERE mf.[tenant]]id]=1 ORDER BY mf.payload,f.payload OPTION(MAXDOP 1);
     EXEC sys.sp_query_store_flush_db;",
        )
        .await;
    }

    pub fn provider(&self) -> MssqlProvider {
        MssqlProvider {
            endpoint_host: "127.0.0.1".into(),
            endpoint_port: self.port,
            environment: culprit_model::Environment::Development,
            pool: self.pool.clone(),
        }
    }

    pub async fn native_missing_index_rows(&self) -> Vec<culprit_mssql_knowledge::row::NativeRow> {
        self.pool
            .observe(|reader| {
                Box::pin(async move {
                    reader
                        .query(
                            "SELECT mid.equality_columns,mid.inequality_columns,migs.user_seeks,migs.user_scans FROM sys.dm_db_missing_index_details mid JOIN sys.dm_db_missing_index_groups mig ON mig.index_handle=mid.index_handle JOIN sys.dm_db_missing_index_group_stats migs ON migs.group_handle=mig.index_group_handle WHERE mid.database_id=DB_ID() AND mid.object_id=OBJECT_ID('dbo.missing_index_fixture') OPTION(MAXDOP 1)",
                            vec![],
                            10,
                        )
                        .await
                        .map_err(crate::read::ReadError::into_error)
                })
            })
            .await
            .unwrap()
            .into_iter()
            .map(crate::value::Rec::into_native)
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn pool(&self) -> &Arc<Pool> {
        &self.pool
    }

    #[cfg(test)]
    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    #[cfg(test)]
    pub(crate) fn password(&self) -> &str {
        &self.password
    }

    #[cfg(test)]
    pub(crate) fn database(&self) -> &str {
        &self.database
    }

    pub async fn drop_database(mut self) {
        drop(self.app);
        drop(self.pool);
        let database = self.database;
        batch(
            &mut self.admin,
            &format!("ALTER DATABASE [{database}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [{database}]"),
        )
        .await;
    }
}
