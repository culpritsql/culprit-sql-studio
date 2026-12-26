//! One bounded oldest-holder statistic, projected by app and export without streaming every transient transaction.
use crate::operations::transactions::{MssqlCleanupHorizon, MssqlCleanupTransaction};
use crate::row::{NativeRow, boolean, invalid_data, optional_boolean, optional_count, optional_text, text};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use crate::sql_time::native_time;
use culprit_model::{ClientName, Counter, NativeActivityIdentity, Result};

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

/// Logged work is established by a positive native log-record count, not by a non-NULL numeric LSN sentinel.
///
/// The five views keep their rows in no order, so one join of them all takes megabytes of query memory. Here each is read once
/// into a small table with a key. `@every` limits nothing: planned for one row, the server fills those tables without a sort.
/// A list can name a transaction twice, and the first one counts.
pub const OLDEST: &str = r#"DECLARE /* culprit */ @every bigint=9223372036854775807;
DECLARE @here table(transaction_id bigint PRIMARY KEY WITH(IGNORE_DUP_KEY=ON),log_record_count bigint,log_bytes_used bigint,begin_lsn numeric(25,0));
INSERT @here SELECT TOP(@every) transaction_id,database_transaction_log_record_count,database_transaction_log_bytes_used,
 database_transaction_begin_lsn FROM sys.dm_tran_database_transactions WHERE database_id=DB_ID() OPTION(MAXDOP 1,OPTIMIZE FOR(@every=1));
DECLARE @versions table(transaction_id bigint PRIMARY KEY WITH(IGNORE_DUP_KEY=ON),is_snapshot bit,sequence_number bigint,age_seconds bigint);
INSERT @versions SELECT TOP(@every) transaction_id,is_snapshot,transaction_sequence_num,elapsed_time_seconds
 FROM sys.dm_tran_active_snapshot_database_transactions OPTION(MAXDOP 1,OPTIMIZE FOR(@every=1));
DECLARE @begun table(transaction_id bigint PRIMARY KEY WITH(IGNORE_DUP_KEY=ON),begun_at datetime);
INSERT @begun SELECT TOP(@every) transaction_id,transaction_begin_time FROM sys.dm_tran_active_transactions OPTION(MAXDOP 1,OPTIMIZE FOR(@every=1));
DECLARE @holders table(confirmed bit,begun_at datetime,transaction_id bigint,session_id int,login_time datetime,
 program_name nvarchar(128),status nvarchar(30));
INSERT @holders SELECT CASE WHEN dt.log_record_count>0 OR snap.is_snapshot=1 THEN 1 ELSE 0 END,at.begun_at,st.transaction_id,
 s.session_id,s.login_time,s.program_name,s.status
 FROM sys.dm_tran_session_transactions st JOIN @here dt ON dt.transaction_id=st.transaction_id
 JOIN @begun at ON at.transaction_id=st.transaction_id LEFT JOIN @versions snap ON snap.transaction_id=st.transaction_id
 JOIN sys.dm_exec_sessions s ON s.session_id=st.session_id
 WHERE s.is_user_process=1 AND s.session_id<>@@SPID AND (@P1=0 OR ISNULL(s.program_name,N'')<>N'culprit')
 AND (dt.log_record_count>0 OR snap.transaction_id IS NOT NULL) OPTION(FORCE ORDER,LOOP JOIN,MAXDOP 1);
DECLARE @confirmed_at datetime,@confirmed_in bigint,@confirmed_by int,@versions_at datetime,@versions_in bigint,@versions_by int;
SELECT @confirmed_at=MIN(CASE WHEN confirmed=1 THEN begun_at END),@versions_at=MIN(CASE WHEN confirmed=0 THEN begun_at END) FROM @holders;
SELECT @confirmed_in=MIN(CASE WHEN confirmed=1 AND begun_at=@confirmed_at THEN transaction_id END),
 @versions_in=MIN(CASE WHEN confirmed=0 AND begun_at=@versions_at THEN transaction_id END) FROM @holders;
SELECT @confirmed_by=MIN(CASE WHEN transaction_id=@confirmed_in THEN session_id END),
 @versions_by=MIN(CASE WHEN transaction_id=@versions_in THEN session_id END) FROM @holders;
SELECT /* culprit */ h.confirmed,CAST(h.session_id AS varchar(10)) AS session_id,
 CONVERT(varchar(40),CAST(h.login_time AS datetime2),126) AS session_generation,
 CAST(h.transaction_id AS varchar(20)) AS transaction_id,
 CONVERT(varchar(40),CAST(h.begun_at AS datetime2),126) AS transaction_generation,
 CONVERT(varchar(40),CAST(GETDATE() AS datetime2),126) AS native_observed_at,
 h.program_name,h.status,dt.log_record_count,dt.log_bytes_used,CONVERT(varchar(25),dt.begin_lsn) AS begin_lsn,
 CASE WHEN snap.transaction_id IS NULL THEN 0 ELSE 1 END AS row_version_participant,snap.is_snapshot AS snapshot_isolation,
 snap.sequence_number AS transaction_sequence_number,snap.age_seconds AS versioning_age_seconds
 FROM @holders h JOIN @here dt ON dt.transaction_id=h.transaction_id LEFT JOIN @versions snap ON snap.transaction_id=h.transaction_id
 WHERE (h.transaction_id=@confirmed_in AND h.session_id=@confirmed_by) OR (h.transaction_id=@versions_in AND h.session_id=@versions_by)
 OPTION(FORCE ORDER,LOOP JOIN,MAXDOP 1)"#;

#[derive(Clone, Copy)]
pub enum Selection {
    Application,
    AllOtherUserSessions,
}
pub async fn read<R: SqlServerSession>(reader: &mut R, selection: Selection) -> Result<MssqlCleanupHorizon> {
    let parameters = vec![SqlParameter::Integer(i64::from(matches!(selection, Selection::Application)))];
    let rows = reader.query(OLDEST, parameters, 3).await.map_err(ReadError::into_error)?;
    let mut horizon = MssqlCleanupHorizon { oldest_confirmed: None, oldest_unattributed_versioning: None };
    if rows.len() > 2 {
        return Err(invalid_data());
    }
    for row in rows {
        let holder = transaction(&row)?;
        let selected = if boolean(&row, "confirmed")? {
            &mut horizon.oldest_confirmed
        } else {
            &mut horizon.oldest_unattributed_versioning
        };
        if selected.replace(Box::new(holder)).is_some() {
            return Err(invalid_data());
        }
    }
    if !horizon.is_valid() {
        return Err(invalid_data());
    }
    Ok(horizon)
}
fn transaction(row: &NativeRow) -> Result<MssqlCleanupTransaction> {
    let begin = native_time(&text(row, "transaction_generation")?)?;
    let now = native_time(&text(row, "native_observed_at")?)?;
    let parse = |value: &str| culprit_model::time::parse_local_time(value).ok_or_else(invalid_data);
    let elapsed = parse(&now)? - parse(&begin)?;
    Ok(MssqlCleanupTransaction {
        session: NativeActivityIdentity {
            id: text(row, "session_id")?,
            generation: native_time(&text(row, "session_generation")?)?,
        },
        transaction: NativeActivityIdentity { id: text(row, "transaction_id")?, generation: begin },
        observed_time_without_offset: now,
        age_seconds: (elapsed >= chrono::Duration::zero()).then(|| Counter::new(elapsed.num_seconds() as u64)),
        program: optional_text(row, "program_name")?.map(ClientName::from),
        native_status: optional_text(row, "status")?,
        log_record_count: optional_count(row, "log_record_count")?,
        log_bytes_used: optional_count(row, "log_bytes_used")?,
        begin_lsn: optional_text(row, "begin_lsn")?,
        row_version_participant: boolean(row, "row_version_participant")?,
        snapshot_isolation: optional_boolean(row, "snapshot_isolation")?,
        transaction_sequence_number: optional_count(row, "transaction_sequence_number")?,
        versioning_age_seconds: optional_count(row, "versioning_age_seconds")?,
    })
}

#[cfg(test)]
mod tests;
