//! When this server started, asked on the connection that read its counters. They can't be older.
use crate::{
    row::{only, required_nonnegative_number, text},
    session::{ReadError, SqlServerSession},
};
use culprit_model::{CountedFrom, CounterStart, Result, UtcInstant};

pub struct ServerStart {
    pub from: CountedFrom,
    /// How long ago that was.
    pub seconds: f64,
}

/// Counted back from now by the server's own ticks, because its start time has no offset. The second more makes it a
/// little too early and never too late.
const SQL: &str = "SELECT /* culprit */ CONVERT(varchar(19),DATEADD(second,\
 CAST((sqlserver_start_time_ms_ticks-ms_ticks)/1000-1 AS int),SYSUTCDATETIME()),126)+'Z' AS started_at,\
 CAST((ms_ticks-sqlserver_start_time_ms_ticks)/1000+1 AS float) AS seconds \
 FROM sys.dm_os_sys_info OPTION(MAXDOP 1)";

pub async fn read<R: SqlServerSession>(reader: &mut R) -> Result<ServerStart> {
    let rows = reader.query(SQL, vec![], 2).await.map_err(ReadError::into_error)?;
    let row = only(&rows)?;
    let at = UtcInstant::parse(&text(row, "started_at")?)?;
    let seconds = required_nonnegative_number(row, "seconds")?;
    Ok(ServerStart { from: CountedFrom { at, proof: CounterStart::ServerStart }, seconds })
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
#[cfg(test)]
mod tests;
