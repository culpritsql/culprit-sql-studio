//! A separately charged COPY_ONLY command admitted only on the nonce-owned single member.
use super::OwnedSourceFixture;
use crate::{
    SourceReadMetrics,
    read::{ReadError, ReadSession, invalid_data},
    test_support::owned_case::until_cancelled,
};
use culprit_model::Result;
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};
use culprit_read::cancellation::CollectionCancellation;

const FIXTURE_COMMAND_STATEMENT_MS: u32 = 30_000;
const FIXTURE_COMMAND_TOTAL_MS: u32 = 35_000;

impl OwnedSourceFixture {
    pub async fn backup_once(&self, cancellation: &CollectionCancellation) -> Result<SourceReadMetrics> {
        if std::env::var_os("CULPRIT_MSSQL_REPLICATION_EXPECT_ROLE").is_some()
            || std::env::var_os("CULPRIT_MSSQL_REPLICATION_EXPECT_GROUP").is_some()
        {
            return Err(invalid_data());
        }
        // This separately paid fixture command is authorized only after positive nonce admission. The native NEWID
        // names a fresh artifact inside the existing container data directory; it supplies no read/capture identity.
        let sql = format!(
            r#"DECLARE /* culprit fixture */ @owned_backup_path nvarchar(260)=
 N'/var/opt/mssql/data/'+DB_NAME()+N'_backup_history_'+CONVERT(nvarchar(36),NEWID())+N'.bak';
BACKUP DATABASE [{}] TO DISK=@owned_backup_path WITH COPY_ONLY,CHECKSUM,NO_COMPRESSION"#,
            self.database
        );
        let budget = CollectionBudget {
            max_queries: 1,
            max_snapshot_rows: 1,
            page_rows: 1,
            page_bytes: 4096,
            total_bytes: 4096,
            statement_timeout_ms: FIXTURE_COMMAND_STATEMENT_MS,
            total_timeout_ms: FIXTURE_COMMAND_TOTAL_MS,
            ..Default::default()
        };
        budget.validate()?;
        let mut command = ReadSession::new(self.pool.clone(), budget);
        let result = until_cancelled(cancellation, async {
            command.query(&sql, vec![], 1).await.map_err(ReadError::into_error)
        })
        .await;
        let shutdown = command.close().await;
        let metrics = command.source_metrics();
        let rows = result?;
        if shutdown != SourceShutdown::Quiescent {
            return Err(CollectionStop::CancellationUnconfirmed.error());
        }
        let metrics = metrics.ok_or_else(invalid_data)?;
        if !rows.is_empty() || command.queries() != 1 {
            return Err(invalid_data());
        }
        Ok(metrics)
    }
}
