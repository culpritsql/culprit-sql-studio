//! The files that an event session of SQL Server writes. Its configuration names one file, and SQL Server makes a new one
//! from that name whenever a file is full.
use culprit_model::{Error, ErrorCode, Result, t};
use std::sync::{Arc, Mutex, PoisonError};

/// The files of the session. SQL Server puts the time of its creation in the name of each file, so the names are in the
/// order of time. If a server doesn't list them, one pattern stands for all of them: the same events for more work.
pub(crate) const FILES: &str = r"@log nvarchar(260)=CONVERT(nvarchar(260),SERVERPROPERTY(N'ErrorLogFileName'));
DECLARE @folder nvarchar(260)=CASE WHEN @P2=N'' THEN LEFT(@log,LEN(@log)-PATINDEX(N'%[\/]%',REVERSE(@log))+1) ELSE @P2 END;
DECLARE @files TABLE(path nvarchar(260) PRIMARY KEY,bytes bigint,written datetime2);
BEGIN TRY INSERT @files EXEC sys.sp_executesql N'SELECT /* culprit */ full_filesystem_path,size_in_bytes,last_write_time FROM sys.dm_os_enumerate_filesystem(@folder,@name)',
 N'@folder nvarchar(260),@name nvarchar(260)',@folder,@P3; END TRY BEGIN CATCH END CATCH;
IF NOT EXISTS(SELECT * FROM @files) INSERT @files VALUES(@P2+@P3,NULL,NULL);";

/// What an answer needs for an event beside its text: up to three paths of 260 characters, and a few numbers.
const BESIDE_ITS_TEXT: u32 = 2_500;

/// The same as so many bytes of text, for a statement that adds up what it sends.
pub(crate) const EVENT_AS_TEXT: u32 = BESIDE_ITS_TEXT.div_ceil(3) * 2;

/// How many bytes of text SQL Server may send in one answer with so many events. The driver drops an answer above its
/// limit as a whole, so a statement has to leave out the texts that don't fit.
///
/// SQL Server counts two bytes for a character, and the limit up to three.
pub(crate) fn text_bytes(answer_bytes: u32, events: usize) -> u32 {
    let events = u32::try_from(events).unwrap_or(u32::MAX);
    answer_bytes.saturating_sub(BESIDE_ITS_TEXT.saturating_mul(events)) / 3 * 2
}

/// The names of the files that SQL Server makes from the configured one.
pub(crate) fn configured_pattern(path: &str) -> Result<String> {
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

pub(crate) fn unavailable() -> Error {
    Error::new(ErrorCode::Unsupported, t!("provider.mssql.deadlocks.configured_file_unavailable"))
}

/// Where in the files a read goes on: behind one buffer of one file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilePlace {
    pub file: String,
    pub after: i64,
}

/// The place that the last read reached. All reads of one provider share it, and it's only kept in memory: a new provider
/// begins without one. It belongs to one run of one server and one configuration of the session, because another server,
/// or the same one after a restart, can have files with the same names.
#[derive(Clone, Default)]
pub struct KeptPlace(Arc<Mutex<Option<(String, FilePlace)>>>);

impl KeptPlace {
    pub(crate) fn of(&self, epoch: &str) -> Option<FilePlace> {
        let kept = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        kept.as_ref().filter(|(of, _)| of == epoch).map(|(_, place)| place.clone())
    }

    pub(crate) fn keep(&self, epoch: &str, place: Option<FilePlace>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = place.map(|place| (epoch.to_owned(), place));
    }
}

#[cfg(test)]
mod tests;
