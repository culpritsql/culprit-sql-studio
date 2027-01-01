//! Process startup is an opaque local source epoch. It is neither a UTC timestamp nor a stable compute ID.
use crate::rights::database_right;
use crate::row::{NativeRow, boolean, invalid_data, optional_counter, optional_text};
use culprit_model::{Result, UnplacedAnswer, UtcInstant, error::SourceRefusal, plan::digest};
use serde::Serialize;

#[derive(Clone, Serialize)]
pub struct ProcessEpoch {
    process_id: Option<String>,
    started_ticks: String,
    started_without_offset: String,
    /// For how long the process has run. Every read of the same process finds another one.
    #[serde(skip)]
    ran_for_ms: u64,
}
impl PartialEq for ProcessEpoch {
    fn eq(&self, other: &Self) -> bool {
        self.process_id == other.process_id
            && self.started_ticks == other.started_ticks
            && self.started_without_offset == other.started_without_offset
    }
}
impl Eq for ProcessEpoch {}

impl ProcessEpoch {
    pub fn decode(row: &NativeRow) -> Result<Option<Self>> {
        let process_id = optional_counter(row, "local_process_id")?;
        let started_ticks = optional_counter(row, "local_started_ticks")?;
        let now_ticks = optional_counter(row, "local_now_ticks")?;
        let started = optional_text(row, "local_started_without_offset")?;
        let visible = boolean(row, "local_epoch_visible")?;
        if !visible {
            if started_ticks.is_some() || now_ticks.is_some() || started.is_some() {
                return Err(invalid_data());
            }
            return Ok(None);
        }
        let (Some(started_ticks), Some(now_ticks), Some(started)) = (started_ticks, now_ticks, started) else {
            return Ok(None);
        };
        let ticks = |value: &str| value.parse::<u64>().map_err(|_| invalid_data());
        let ran_for_ms = ticks(&now_ticks)?.checked_sub(ticks(&started_ticks)?).ok_or_else(invalid_data)?;
        if process_id.as_deref().map(ticks).transpose()? == Some(0) {
            return Err(invalid_data());
        }
        let started_without_offset = crate::sql_time::native_time(&started)?;
        Ok(Some(Self { process_id, started_ticks, started_without_offset, ran_for_ms }))
    }

    pub(crate) fn ran_for_ms(&self) -> u64 {
        self.ran_for_ms
    }

    /// Existing counter point columns supply the same process/startup witness without a second sys-info read.
    pub fn matches_counter_point(&self, row: &NativeRow) -> Result<bool> {
        let process = optional_counter(row, "process_id")?;
        let started = optional_counter(row, "started_at_ticks")?;
        let now = optional_counter(row, "ms_ticks")?;
        Ok(process == self.process_id
            && started.as_deref() == Some(self.started_ticks.as_str())
            && now.as_deref().is_some_and(|now| {
                now.parse::<u64>()
                    .ok()
                    .zip(self.started_ticks.parse::<u64>().ok())
                    .is_some_and(|(now, started)| now >= started)
            }))
    }

    pub fn key(&self) -> Result<String> {
        serde_json::to_vec(self).map(|bytes| digest(&bytes)).map_err(|_| invalid_data())
    }
}

/// When a process started that had run for so long at `read_at`. SQL Server counts this without a jump, and its own start
/// time doesn't say which time zone it is in.
pub(crate) fn started_at(read_at: &str, ran_for_ms: u64) -> Option<UtcInstant> {
    let read_at = UtcInstant::parse(read_at).ok()?.millis();
    UtcInstant::from_millis(read_at.checked_sub(i64::try_from(ran_for_ms).ok()?)?).ok()
}

pub(crate) const COLUMNS: &str = "@local_process_id AS local_process_id,@local_started_ticks AS local_started_ticks,@local_now_ticks AS local_now_ticks,@local_started_without_offset AS local_started_without_offset,@local_epoch_visible AS local_epoch_visible";

/// Azure SQL Database returns NULL for SERVERPROPERTY('ProcessID'); startup ticks and start time from
/// sys.dm_os_sys_info form the local process epoch when readable. Standalone tiers grant sys.dm_os_sys_info
/// through VIEW DATABASE [PERFORMANCE] STATE to contained users, while elastic pools and S0/S1 require server
/// state access; a missing right withholds only this authority, preserving the actor baseline.
/// https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-os-sys-info-transact-sql
/// https://learn.microsoft.com/azure/azure-sql/database/security-server-roles
macro_rules! azure_epoch_read {
    ($($permission:expr),+) => {
        concat!(
            r#"
DECLARE /* culprit */ @local_process_id bigint=TRY_CONVERT(bigint,SERVERPROPERTY('ProcessID')),
 @local_started_ticks bigint=NULL,@local_now_ticks bigint=NULL,@local_started_without_offset varchar(40)=NULL,
 @local_epoch_visible bit=0;
"#,
            $($permission,)+
            r#"
BEGIN
 BEGIN TRY
  SELECT /* culprit */ @local_started_ticks=sqlserver_start_time_ms_ticks,@local_now_ticks=ms_ticks,
   @local_started_without_offset=CONVERT(varchar(40),CAST(sqlserver_start_time AS datetime2),126)
  FROM sys.dm_os_sys_info OPTION(MAXDOP 1);
  SET @local_epoch_visible=1;
 END TRY
 BEGIN CATCH
  IF ERROR_NUMBER() NOT IN("#,
            crate::activity::reads::visibility::missing_right_errors!(),
            r#") THROW;
  SET @local_started_ticks=NULL;
  SET @local_now_ticks=NULL;
  SET @local_started_without_offset=NULL;
 END CATCH
END;
"#
        )
    };
}
macro_rules! visible_epoch_read {
    ($database:literal) => {
        azure_epoch_read!(
            $database,
            " AND (",
            database_right!("'VIEW DATABASE STATE'"),
            "=1
 OR ",
            database_right!("'VIEW DATABASE PERFORMANCE STATE'"),
            "=1
 OR IS_SRVROLEMEMBER('##MS_ServerStateReader##')=1
 OR HAS_PERMS_BY_NAME(NULL,NULL,'VIEW SERVER STATE')=1
 OR HAS_PERMS_BY_NAME(NULL,NULL,'VIEW SERVER PERFORMANCE STATE')=1)"
        )
    };
}
pub(super) const AZURE_READ: &str = visible_epoch_read!("IF DB_NAME()<>'master'");
/// For any edition. Only in Azure SQL Database is `master` another server than the databases are on.
pub(crate) const SESSION_READ: &str =
    visible_epoch_read!("IF (DB_NAME()<>'master' OR CONVERT(int,SERVERPROPERTY('EngineEdition')) BETWEEN 1 AND 4)");
const POOL_READ: &str = azure_epoch_read!(
    "IF DB_NAME()<>'master' AND EXISTS(SELECT 1 FROM sys.fn_my_permissions(NULL,N'SERVER') WHERE permission_name=N'VIEW SERVER PERFORMANCE STATE')"
);

pub(super) const UNAVAILABLE_COLUMNS: &str = "CAST(NULL AS bigint) AS local_process_id,CAST(NULL AS bigint) AS local_started_ticks,CAST(NULL AS bigint) AS local_now_ticks,CAST(NULL AS varchar(40)) AS local_started_without_offset,CAST(0 AS bit) AS local_epoch_visible";

/// The start of the process that serves this database, for a caller that already knows whose process it is.
pub(crate) fn start_query() -> String {
    format!("{AZURE_READ} SELECT /* culprit */ {COLUMNS}")
}
pub(crate) async fn read_start(reader: &mut impl crate::session::SqlServerSession) -> Result<Option<ProcessEpoch>> {
    ProcessEpoch::decode(&crate::session::one(reader, &start_query()).await?)
}

/// What the process of an elastic pool keeps from a login without the role.
pub(crate) fn hidden_in_a_pool() -> UnplacedAnswer {
    UnplacedAnswer::new("sqlserver_start_time", None).needs("##MS_ServerStateReader##")
}

/// The start of the process behind a readable copy. A copy has sessions, waits and memory of its own, and without its start
/// nobody could tell them from those of the primary.
pub(crate) async fn start_of_copy(reader: &mut impl crate::session::SqlServerSession) -> Result<String> {
    match read_start(reader).await? {
        Some(process) => process.key(),
        None => Err(SourceRefusal::hidden_server(&hidden_in_a_pool()).into_error()),
    }
}

/// The pool checks its effective native permission and reuses the same startup body/decoder. No username grants scope.
pub struct Observation {
    pub epoch: Option<ProcessEpoch>,
    pub replica_id: Option<String>,
}
pub(crate) fn azure_query() -> String {
    format!("{POOL_READ} SELECT /* culprit */ {COLUMNS},{} AS replica_id", crate::replica::ID_EXPRESSION)
}
pub async fn read_azure(reader: &mut impl crate::session::SqlServerSession) -> Result<Observation> {
    let row = crate::session::one(reader, &azure_query()).await?;
    Ok(Observation { epoch: ProcessEpoch::decode(&row)?, replica_id: crate::replica::id(&row, "replica_id")? })
}
