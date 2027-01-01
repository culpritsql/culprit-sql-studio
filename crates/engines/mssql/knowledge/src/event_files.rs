//! The files that an event session of SQL Server writes. Its configuration names one file, and SQL Server makes a new one
//! from that name whenever a file is full.
use crate::sql_time::TICK;
use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use culprit_model::{Error, ErrorCode, Result, t};

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
#[cfg(test)]
pub(crate) mod histories;
#[cfg(any(test, feature = "native-test-support"))]
pub mod played;
pub(crate) mod walk;

/// The files of the session, and where each of them ends. SQL Server puts the time of its creation in the name of each file,
/// so the names are in the order of time.
///
/// Windows only updates its list of a folder when somebody opens a file or closes it. So the size of the file that SQL
/// Server writes is from the last time that somebody looked into it, and what happened since then is behind that. Unless
/// the server says that it's on Linux, this opens the file, and lists all of them once more.
///
/// If a server doesn't list them, one pattern stands for all of them: the same events for more work. Nobody has measured what
/// a Managed Instance says about the size, so it isn't asked.
pub(crate) const FILES: &str = r"@log nvarchar(260)=CONVERT(nvarchar(260),SERVERPROPERTY(N'ErrorLogFileName'));
DECLARE @folder nvarchar(260)=CASE WHEN @P2=N'' THEN LEFT(@log,LEN(@log)-PATINDEX(N'%[\/]%',REVERSE(@log))+1) ELSE @P2 END;
DECLARE @files TABLE(path nvarchar(260) PRIMARY KEY,bytes bigint,written datetime2);
DECLARE @given nvarchar(100)=N'@folder nvarchar(260),@name nvarchar(260)',@is_on_linux int=0,
 @list nvarchar(500)=N'SELECT /* culprit */ full_filesystem_path,size_in_bytes,last_write_time FROM sys.dm_os_enumerate_filesystem(@folder,@name)';
BEGIN TRY
 EXEC sys.sp_executesql N'SELECT /* culprit */ @yes=COUNT(*) FROM sys.dm_os_host_info WHERE host_platform=N''Linux''',N'@yes int OUTPUT',@is_on_linux OUTPUT;
END TRY BEGIN CATCH END CATCH;
IF SERVERPROPERTY(N'EngineEdition')<>8 BEGIN
 BEGIN TRY
  INSERT @files EXEC sys.sp_executesql @list,@given,@folder,@P3;
  IF @is_on_linux=0 AND EXISTS(SELECT * FROM @files) BEGIN
   DECLARE @opened int;
   SELECT @opened=COUNT(*) FROM @files f CROSS APPLY(SELECT TOP(1) file_offset FROM sys.fn_xe_file_target_read_file(f.path,NULL,NULL,NULL)) e
   WHERE f.path=(SELECT MAX(path) FROM @files) OR f.written=(SELECT MAX(written) FROM @files) OPTION(MAXDOP 1);
   DELETE @files;
   INSERT @files EXEC sys.sp_executesql @list,@given,@folder,@P3;
  END;
 END TRY BEGIN CATCH DELETE @files; END CATCH;
END;
IF NOT EXISTS(SELECT * FROM @files) INSERT @files VALUES(@P2+@P3,NULL,NULL);";

/// SQL Server writes the events of `system_health` into the file after two minutes at the latest, unless somebody has changed
/// that. The third minute is for a server that is slow to do it.
pub(crate) const LATE_BY_SECONDS: u32 = 180;
pub(crate) const WRITTEN_AFTER: TimeDelta = TimeDelta::seconds(LATE_BY_SECONDS as i64);
const SLOW_TO_WRITE: TimeDelta = TimeDelta::minutes(1);
/// Without a limit, an event waits until its buffer is full. Nobody knows when that is, so an answer only counts on this.
pub(crate) const WRITTEN_LATE: TimeDelta = TimeDelta::hours(1);

/// The files of a session, as its configuration names them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Log {
    pub pattern: String,
    /// So long after an event happened it can still come into a file.
    pub written_after: TimeDelta,
}

impl Log {
    /// `max_dispatch_latency` is in milliseconds, and 0 means that there is no limit.
    pub fn configured(path: &str, max_dispatch_latency: i64) -> Result<Self> {
        let limit = Some(max_dispatch_latency).filter(|limit| *limit > 0).and_then(TimeDelta::try_milliseconds);
        let written_after =
            limit.map_or(WRITTEN_LATE, |limit| (limit + SLOW_TO_WRITE).clamp(WRITTEN_AFTER, WRITTEN_LATE));
        Ok(Self { pattern: configured_pattern(path)?, written_after })
    }
}

/// What an answer needs for an event beside its text: up to three paths of 260 characters, and a few numbers.
const BESIDE_ITS_TEXT: u32 = 2_500;

/// How many bytes of text SQL Server may send in one answer with so many events. The driver drops an answer above its
/// limit as a whole, so a statement has to leave out the texts that don't fit.
///
/// SQL Server counts two bytes for a character, and the limit up to three.
pub(crate) fn text_bytes(answer_bytes: u32, events: usize) -> u32 {
    let events = u32::try_from(events).unwrap_or(u32::MAX);
    answer_bytes.saturating_sub(BESIDE_ITS_TEXT.saturating_mul(events)) / 3 * 2
}

/// How many events an answer may name without taking more than half of the room for their texts.
pub(crate) fn events_in_half(answer_bytes: u32) -> usize {
    (answer_bytes / 2 / BESIDE_ITS_TEXT) as usize
}

/// The names of the files that SQL Server makes from the configured one.
fn configured_pattern(path: &str) -> Result<String> {
    let windows_drive = path.as_bytes().get(0..3).is_some_and(|prefix| {
        prefix[0].is_ascii_alphabetic() && prefix[1] == b':' && matches!(prefix[2], b'\\' | b'/')
    });
    let unix_absolute = path.starts_with('/');
    let unc_absolute = path.strip_prefix(r"\\").is_some_and(|tail| {
        let mut parts = tail.split('\\');
        parts.next().is_some_and(|server| !server.is_empty())
            && parts.next().is_some_and(|share| !share.is_empty())
            && parts.next().is_some_and(|file| !file.is_empty())
    });
    // A new server has only the name here. SQL Server itself looks for it in its own log folder.
    let bare_name = !path.contains(['/', '\\', ':']);
    if !(windows_drive || unix_absolute || unc_absolute || bare_name)
        || path.chars().any(char::is_control)
        || path.contains(['*', '?', '#'])
    {
        return Err(unavailable());
    }
    let (stem, extension) = path.rsplit_once('.').ok_or_else(unavailable)?;
    if !extension.eq_ignore_ascii_case("xel") || stem.is_empty() || stem.ends_with(['/', '\\']) {
        return Err(unavailable());
    }
    Ok(format!("{stem}_*.{extension}"))
}

/// SQL Server lists the files of one folder. Without a folder it is the one of its own log.
pub(crate) fn folder_and_name(pattern: &str) -> (&str, &str) {
    pattern.split_at(pattern.rfind(['/', '\\']).map_or(0, |separator| separator + 1))
}

/// Since when a list is complete that has these events and left out one of this time and all before it. Events of the same
/// time can be on both sides of the cut, so the list is complete only from the next time on.
pub(crate) fn read_back_to(mut kept: impl Iterator<Item = DateTime<Utc>>, left_out: DateTime<Utc>) -> DateTime<Utc> {
    kept.find(|at| *at > left_out).unwrap_or(left_out + TICK)
}

pub(crate) fn utc(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Nanos, true)
}

pub(crate) fn unavailable() -> Error {
    Error::new(ErrorCode::Unsupported, t!("provider.mssql.deadlocks.configured_file_unavailable"))
}

#[cfg(test)]
mod tests;
