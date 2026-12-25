//! Which procedures, functions and triggers a session is changing right now.
//!
//! sys.dm_exec_sql_text, OBJECT_NAME and some others wait for a lock while an ALTER is open. A read that calls them for
//! many rows then loses all of its rows because of one object. So such a read first asks for each module alone, without
//! waiting, and leaves out the ones that are being changed.
use crate::session::LOCK_WAIT_MS;

#[cfg(test)]
mod tests;

/// One read asks about this many modules. Each costs about 0.05 milliseconds of CPU.
const MOST_MODULES: u32 = 128;

/// Statements for the beginning of a batch. `handles` is a SELECT with one column, `handle`, that holds sql_handle
/// values as hexadecimal text. Only the handle of a module begins with 03, and only a module can be changed.
///
/// The error of a lock that isn't free at once is caught here. Every other error leaves the batch as it does without
/// this part. Both ways set the wait for a lock back to what it is in every read.
///
/// Nothing here may sort. SQL Server gives memory for a sort before the statement begins, and this also has to answer
/// while sessions wait for memory.
pub fn probe(handles: &str) -> String {
    format!(
        r#"DECLARE @modules varchar(max)=ISNULL((SELECT q.handle+'.' FROM({handles}) q
 WHERE q.handle LIKE '03%' FOR XML PATH('')),''),@changing varchar(max)='',@module varchar(130),
 @probes int={MOST_MODULES},@object int;
SET LOCK_TIMEOUT 0;
WHILE @modules<>'' AND @probes>0
BEGIN
 SET @module=LEFT(@modules,CHARINDEX('.',@modules));
 SET @modules=REPLACE(@modules,@module,'');
 SET @probes-=1;
 BEGIN TRY
  SELECT @object=objectid FROM sys.dm_exec_sql_text(CONVERT(varbinary(64),LEFT(@module,LEN(@module)-1),2));
 END TRY
 BEGIN CATCH
  IF ERROR_NUMBER()<>1222 BEGIN SET LOCK_TIMEOUT {LOCK_WAIT_MS}; THROW; END;
  SET @changing+=@module;
 END CATCH;
END;
SET LOCK_TIMEOUT {LOCK_WAIT_MS};
"#
    )
}

/// Whether the read can ask for the text of this handle without waiting for a lock.
pub fn readable(handle: &str) -> String {
    format!("CHARINDEX({handle}+'.',@changing+@modules)=0")
}

/// Why the read didn't ask for it, or NULL if it did. The words are those of
/// [`PayloadUnavailable`](culprit_model::plan::PayloadUnavailable).
pub fn why_not(handle: &str) -> String {
    format!(
        "CASE WHEN CHARINDEX({handle}+'.',@changing)>0 THEN 'being-changed' \
         WHEN CHARINDEX({handle}+'.',@modules)>0 THEN 'not-collected' END"
    )
}
