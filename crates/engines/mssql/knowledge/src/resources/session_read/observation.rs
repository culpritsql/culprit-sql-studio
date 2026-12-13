//! Original native session identification and independent samples shared by qualification and owned controls.
#[cfg(any(test, feature = "native-test-support"))]
use crate::row::{optional_signed_integer, optional_text};
use crate::{
    activity::reads::IdentityDetail,
    local_source,
    row::{NativeRow, boolean, integer, invalid_data, optional_integer, text},
    session::{ReadError, SqlServerSession},
    sql_parameter::SqlParameter,
};
use culprit_model::Result;
use culprit_model::time::canonical_time;
use culprit_protocol::CollectionStop;
use culprit_protocol::NativeReadContext;

#[derive(Clone)]
pub struct SessionIdentity {
    pub id: i64,
    pub login: String,
}
#[derive(Clone)]
pub struct Counters {
    pub cpu_ms: u64,
    pub logical_reads: u64,
    pub reads: u64,
    pub dirty_marks: u64,
}
pub struct Sample {
    pub observed_at: String,
    pub counters: Counters,
    pub memory_pages: Option<u64>,
    pub active: bool,
    #[cfg(any(test, feature = "native-test-support"))]
    pub wait: Option<String>,
    #[cfg(any(test, feature = "native-test-support"))]
    pub blocker: Option<i64>,
    #[cfg(any(test, feature = "native-test-support"))]
    pub granted_kb: Option<u64>,
    #[cfg(any(test, feature = "native-test-support"))]
    pub requested_kb: Option<u64>,
    #[cfg(any(test, feature = "native-test-support"))]
    pub used_kb: Option<u64>,
}
pub struct PreparedSession {
    pub identity: SessionIdentity,
    pub context: NativeReadContext,
    pub authority: local_source::Context,
    #[cfg(any(test, feature = "native-test-support"))]
    pub metadata: NativeRow,
}
pub async fn prepare<R: SqlServerSession>(
    reader: &mut R,
    host: &str,
    port: u16,
    detail: IdentityDetail,
) -> Result<PreparedSession> {
    if host.trim().is_empty() || host.contains('\0') || port == 0 {
        return Err(invalid_data());
    }
    let rows = reader.query(IDENTITY_SQL, vec![], 1).await.map_err(ReadError::into_error)?;
    let [row] = rows.as_slice() else {
        return Err(invalid_data());
    };
    let identity = SessionIdentity {
        id: integer(row, "session_id")?,
        login: crate::sql_time::native_time(&text(row, "login_time")?)?,
    };
    if !(1..=i16::MAX as i64).contains(&identity.id)
        || !crate::activity::session_context::MssqlSessionContext::login_is_established(
            &identity.login,
            culprit_model::identity::SessionLifecycle::Unknown,
        )
    {
        return Err(invalid_data());
    }
    let (authority, _metadata) =
        local_source::read_initial(reader, host, port, detail, local_source::Detail::Authority).await?;
    let context = authority.completed(&authority)?;
    if !authority.is_qualified() || !context.has_qualified_local_owner() {
        return Err(invalid_data());
    }
    Ok(PreparedSession {
        identity,
        context,
        authority,
        #[cfg(any(test, feature = "native-test-support"))]
        metadata: _metadata,
    })
}
pub async fn observer_scope<R: SqlServerSession>(
    reader: &mut R,
    source: &NativeReadContext,
    host: &str,
    port: u16,
) -> Result<NativeReadContext> {
    let authority = local_source::Context::read(reader, host, port).await?;
    let context = authority.completed(&authority)?;
    if !context.matches_earlier_scope(source) {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(context)
}
pub async fn sample<R: SqlServerSession>(reader: &mut R, identity: &SessionIdentity) -> Result<Option<Sample>> {
    let rows = reader
        .query(SAMPLE_SQL, vec![SqlParameter::Integer(identity.id), SqlParameter::Text(identity.login.clone())], 2)
        .await
        .map_err(ReadError::into_error)?;
    let [row] = rows.as_slice() else {
        return if rows.is_empty() { Ok(None) } else { Err(CollectionStop::SourceChanged.error()) };
    };
    Ok(Some(Sample {
        observed_at: canonical_time(&text(row, "observed_at")?)?,
        counters: Counters::read(row)?,
        memory_pages: optional_count(row, "memory_pages")?,
        active: boolean(row, "active")?,
        #[cfg(any(test, feature = "native-test-support"))]
        wait: optional_text(row, "wait_type")?,
        #[cfg(any(test, feature = "native-test-support"))]
        blocker: optional_signed_integer(row, "blocking_session_id")?,
        #[cfg(any(test, feature = "native-test-support"))]
        granted_kb: optional_count(row, "granted_kb")?,
        #[cfg(any(test, feature = "native-test-support"))]
        requested_kb: optional_count(row, "requested_kb")?,
        #[cfg(any(test, feature = "native-test-support"))]
        used_kb: optional_count(row, "used_kb")?,
    }))
}
impl Counters {
    pub fn read(row: &NativeRow) -> Result<Self> {
        Ok(Self {
            cpu_ms: count(row, "cpu_ms")?,
            logical_reads: count(row, "logical_reads")?,
            reads: count(row, "reads")?,
            dirty_marks: count(row, "dirty_marks")?,
        })
    }
}
fn count(row: &NativeRow, key: &str) -> Result<u64> {
    optional_count(row, key)?.ok_or_else(invalid_data)
}
fn optional_count(row: &NativeRow, key: &str) -> Result<Option<u64>> {
    optional_integer(row, key)?.map(|value| u64::try_from(value).map_err(|_| invalid_data())).transpose()
}
const IDENTITY_SQL: &str = "SELECT /* culprit */ CONVERT(bigint,@@SPID) AS session_id,CONVERT(varchar(33),CONVERT(datetime2(7),login_time),126) AS login_time FROM sys.dm_exec_sessions WHERE session_id=@@SPID";
const SAMPLE_SQL: &str = "SELECT /* culprit */ CONVERT(varchar(40),SYSUTCDATETIME(),127)+'Z' AS observed_at,CONVERT(bigint,s.cpu_time) AS cpu_ms,s.logical_reads,s.reads,s.writes AS dirty_marks,s.memory_usage AS memory_pages,CAST(CASE WHEN r.session_id IS NULL THEN 0 ELSE 1 END AS bit) AS active,r.wait_type,r.blocking_session_id,CONVERT(bigint,g.granted_memory_kb) AS granted_kb,CONVERT(bigint,g.requested_memory_kb) AS requested_kb,CONVERT(bigint,g.used_memory_kb) AS used_kb FROM sys.dm_exec_sessions s LEFT JOIN sys.dm_exec_requests r ON r.session_id=s.session_id LEFT JOIN sys.dm_exec_query_memory_grants g ON g.session_id=r.session_id AND g.request_id=r.request_id WHERE s.session_id=@P1 AND CONVERT(datetime2(7),s.login_time)=CONVERT(datetime2(7),@P2,126) OPTION(MAXDOP 1)";
