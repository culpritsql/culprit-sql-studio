//! Own the real bounded columnstore rowgroup fixture and retire its original control session.
use super::*;
use culprit_mssql_knowledge::columnstore_rowgroups::MssqlColumnstoreTarget;
use culprit_protocol::CollectionStop;
use futures_util::future::LocalBoxFuture;
use std::ops::Range;

pub struct RowgroupFixture<'a>(Fixture<'a>);

impl RowgroupFixture<'_> {
    pub fn provider(&self) -> crate::MssqlProvider {
        self.0.owned.provider()
    }

    pub async fn target(&self, stage: &str) -> MssqlColumnstoreTarget {
        let parent = compare(&self.0, stage, None).await.expect("actual native CSI configuration");
        MssqlColumnstoreTarget {
            table: parent.table.clone(),
            index_id: parent.index_id,
            table_modified_without_offset: parent.table_modified_without_offset.clone(),
            partition_number: Some(1),
        }
    }

    /// The same index with all of its partitions.
    pub async fn whole_target(&self, stage: &str) -> MssqlColumnstoreTarget {
        MssqlColumnstoreTarget { partition_number: None, ..self.target(stage).await }
    }

    pub async fn prove_native_denial(&mut self, target: &MssqlColumnstoreTarget) {
        denied_target(&mut self.0, target).await;
    }

    pub async fn delete_row(&mut self) {
        self.0.command(&format!(
            "DELETE FROM dbo.[{}] WHERE id=1; IF @@ROWCOUNT<>1 THROW 51000,'owned rowgroup delete quota incomplete',1;",
            self.0.table,
        )).await;
    }

    /// One compressed row group in each of `partitions` partitions. Two of the three rows of those in `deleted` go again, and the
    /// partitions in `open` get rows that aren't compressed yet.
    pub async fn spread(&mut self, partitions: u32, deleted: Range<u32>, open: Range<u32>) {
        let table = &self.0.table;
        let edges = (1..partitions).map(|edge| edge.to_string()).collect::<Vec<_>>().join(",");
        let spread = format!(
            "CREATE PARTITION FUNCTION [{table}](int) AS RANGE RIGHT FOR VALUES({edges}); \
             CREATE PARTITION SCHEME [{table}] AS PARTITION [{table}] ALL TO([PRIMARY]); \
             TRUNCATE TABLE dbo.[{table}]; DROP INDEX cci_owned ON dbo.[{table}]; \
             INSERT dbo.[{table}] SELECT p.n,v.n FROM (SELECT TOP({partitions}) ROW_NUMBER() OVER(ORDER BY (SELECT 1))-1 AS n \
             FROM sys.all_columns) p CROSS JOIN (VALUES(1),(2),(3)) v(n); \
             CREATE CLUSTERED COLUMNSTORE INDEX cci_owned ON dbo.[{table}] WITH(MAXDOP=1) ON [{table}](id);"
        );
        let change = format!(
            "DELETE dbo.[{table}] WHERE id>={} AND id<{} AND payload<3; \
             INSERT dbo.[{table}] SELECT DISTINCT id,4 FROM dbo.[{table}] WHERE id>={} AND id<{};",
            deleted.start, deleted.end, open.start, open.end
        );
        self.0.command(&spread).await;
        self.0.command(&change).await;
    }

    pub async fn truncate(&mut self) {
        self.0.command(&format!("TRUNCATE TABLE dbo.[{}]", self.0.table)).await;
    }

    pub fn require_quiescent(&mut self, shutdown: SourceShutdown) {
        if shutdown != SourceShutdown::Quiescent {
            self.0.control_available = false;
        }
        assert_eq!(shutdown, SourceShutdown::Quiescent);
    }
}

async fn denied_target(fixture: &mut Fixture<'_>, target: &MssqlColumnstoreTarget) {
    let pool = Arc::new(Pool::new(
        fixture.owned.connection_config(&fixture.owned.database, "culprit-rowgroup-denied-control"),
        None,
    ));
    let mut reader = ReadSession::application(pool);
    let result = AssertUnwindSafe(async {
        reader
            .query(&format!("EXECUTE AS USER=N'{}'", fixture.user), vec![], 1)
            .await
            .map_err(ReadError::into_error)
            .unwrap();
        let visible = denied_visibility(&mut reader, fixture, &target.table)
            .await
            .expect("native denied permission and exact owned SELECT");
        let Err(error) =
            culprit_mssql_knowledge::catalog::reads::columnstore_rowgroups::target(&mut reader, target).await
        else {
            panic!("the native denied target cannot produce an available observation");
        };
        assert!(
            error.code == culprit_model::ErrorCode::PermissionDenied
                || !visible && CollectionStop::from_error(&error) == CollectionStop::SourceUnavailable,
            "only the proved native permission/visibility refusal is expected"
        );
        assert_eq!(denied_visibility(&mut reader, fixture, &target.table).await.unwrap(), visible);
    })
    .catch_unwind()
    .await;
    let shutdown = reader.close().await;
    if shutdown != SourceShutdown::Quiescent {
        fixture.control_available = false;
    }
    assert_eq!(shutdown, SourceShutdown::Quiescent);
    if let Err(panic) = result {
        resume_unwind(panic);
    }
}
pub async fn with_rowgroup_fixture(work: impl for<'a> FnOnce(&'a mut RowgroupFixture<'_>) -> LocalBoxFuture<'a, ()>) {
    let owned = OwnedSourceFixture::open("culprit-rowgroup-fixture").await.unwrap();
    let suffix = format!("{}_{}", std::process::id(), chrono::Utc::now().timestamp_nanos_opt().unwrap());
    let mut fixture = RowgroupFixture(Fixture {
        owned: &owned,
        table: format!("culprit_rowgroups_{suffix}"),
        user: format!("culprit_rowgroups_reader_{suffix}"),
        owns: false,
        control_available: true,
    });
    let outcome = AssertUnwindSafe(async {
        fixture.0.initialize().await;
        work(&mut fixture).await;
    })
    .catch_unwind()
    .await;
    if owned.source_shutdown() != SourceShutdown::Quiescent {
        fixture.0.control_available = false;
    }
    let cleanup = AssertUnwindSafe(fixture.0.cleanup()).catch_unwind().await;
    if let Err(panic) = outcome {
        resume_unwind(panic);
    }
    cleanup.expect("original fixture cleanup");
}
