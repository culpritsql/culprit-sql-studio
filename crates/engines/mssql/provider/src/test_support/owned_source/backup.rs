//! Separately charged commands about backups, admitted only on the nonce-owned single member.
use super::OwnedSourceFixture;
use crate::{
    SourceReadMetrics,
    read::{Parameter, ReadError, ReadSession, invalid_data},
    test_support::owned_case::until_cancelled,
};
use culprit_model::Result;
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};
use tokio_util::sync::CancellationToken;

const FIXTURE_COMMAND_STATEMENT_MS: u32 = 30_000;
const FIXTURE_COMMAND_TOTAL_MS: u32 = 35_000;

/// What msdb would remember of a full backup that ended @P1 hours ago, or of none, and of @P2 log backups since then. Everything
/// that it remembered of this database before is taken away first, also the real backup of another test. msdb keeps the times
/// of the server's own clock.
const REMEMBER: &str = r#"SET /* culprit fixture */ NOCOUNT,XACT_ABORT ON;
DECLARE @owned uniqueidentifier=(SELECT database_guid FROM sys.database_recovery_status WHERE database_id=DB_ID()),@now datetime=GETDATE(),@media int;
IF DB_ID()<=4 OR DB_NAME()<>@P3 OR @owned IS NULL THROW 50000,'Owned history target unavailable',1;
BEGIN TRANSACTION;
EXEC msdb.dbo.sp_delete_database_backuphistory @database_name=@P3;
DELETE msdb.dbo.backupmediaset WHERE software_name=N'culprit fixture';
IF @P2>0 BEGIN
 INSERT msdb.dbo.backupmediaset(media_uuid,media_family_count,software_name) VALUES(NEWID(),1,N'culprit fixture');
 SET @media=SCOPE_IDENTITY();
 WITH logs AS(SELECT TOP(@P2) ROW_NUMBER() OVER(ORDER BY (SELECT NULL)) AS place FROM sys.all_columns a CROSS JOIN sys.all_columns b)
 INSERT msdb.dbo.backupset(backup_set_uuid,media_set_id,type,database_name,database_guid,user_name,backup_start_date,backup_finish_date,is_copy_only,is_damaged)
 SELECT NEWID(),@media,kept.type,DB_NAME(),@owned,N'culprit fixture',kept.ended,kept.ended,0,0
 FROM(SELECT 'D' AS type,DATEADD(hour,-@P1,@now) AS ended WHERE @P1>0
  UNION ALL SELECT 'L',DATEADD(second,-CAST(@P1 AS bigint)*3600*(@P2-place)/@P2,@now) FROM logs) kept
 ORDER BY kept.ended,kept.type;
END;
COMMIT;"#;

impl OwnedSourceFixture {
    /// Make msdb remember a full backup that ended some hours ago, and as many log backups since then, and nothing else of this
    /// database. Without log backups nothing at all is left.
    pub async fn remember_backups(&self, full_hours_ago: u32, logs: u32, stop: &CancellationToken) -> Result<()> {
        let parameters = vec![
            Parameter::Integer(full_hours_ago.into()),
            Parameter::Integer(logs.into()),
            Parameter::Text(self.database.clone()),
        ];
        self.command(REMEMBER, parameters, stop).await.map(|_| ())
    }

    pub async fn backup_once(&self, cancellation: &CancellationToken) -> Result<SourceReadMetrics> {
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
        self.command(&sql, vec![], cancellation).await
    }

    async fn command(
        &self,
        sql: &str,
        parameters: Vec<Parameter>,
        cancellation: &CancellationToken,
    ) -> Result<SourceReadMetrics> {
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
            command.query(sql, parameters, 1).await.map_err(ReadError::into_error)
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
