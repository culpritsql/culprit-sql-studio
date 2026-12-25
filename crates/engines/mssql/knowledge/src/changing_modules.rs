//! Which procedures, functions, triggers and other objects a session is changing right now.
//!
//! sys.dm_exec_sql_text, OBJECT_NAME and some others wait for a lock while an ALTER is open. A read that calls them for
//! many rows then loses all of its rows because of one object. So such a read first asks for each object alone, without
//! waiting, and leaves out the ones that are being changed.
use crate::session::LOCK_WAIT_MS;

#[cfg(test)]
mod tests;

/// Schema and name of an object in the database that the session reads, as a column. sys.objects doesn't wait in a session
/// that reads uncommitted rows, as every read of Culprit does. So during a change this can be a name that isn't committed.
macro_rules! name_in_this_database {
    ($object_id:expr) => {
        concat!(
            "(SELECT its_schema.name+N'.'+named.name FROM sys.objects named JOIN sys.schemas its_schema",
            " ON its_schema.schema_id=named.schema_id WHERE named.object_id=",
            $object_id,
            ")"
        )
    };
}
pub(crate) use name_in_this_database;

/// One read asks about this many objects. Each costs about 0.05 milliseconds of CPU.
const MOST_OBJECTS: u32 = 128;

/// Statements for the beginning of a batch that reads texts. `handles` is a SELECT with one column, `handle`, that holds
/// sql_handle values as hexadecimal text. Only the handle of a module begins with 03, and only a module can be changed.
pub fn probe(handles: &str) -> String {
    each(
        &format!("SELECT q.handle+'.' FROM({handles}) q WHERE q.handle LIKE '03%'"),
        "SELECT @object=objectid FROM sys.dm_exec_sql_text(CONVERT(varbinary(64),LEFT(@module,LEN(@module)-1),2))",
    )
}

/// The same for a batch that reads names with OBJECT_NAME. `objects` is a SELECT with `database_id` and `object_id`.
/// Only the names of other databases need it: those of the current one are in sys.objects, which doesn't wait.
pub fn probe_names(objects: &str) -> String {
    let second = "CHARINDEX(':',@module,2)";
    each(
        &format!("SELECT {}+'.' FROM({objects}) q", named("q.database_id", "q.object_id")),
        &format!(
            "SET @object=LEN(OBJECT_NAME(SUBSTRING(@module,{second}+1,LEN(@module)-{second}-1),\
             SUBSTRING(@module,2,{second}-2)))"
        ),
    )
}

/// What [`readable`] takes for an object that [`probe_names`] asked about.
pub fn named(database: &str, object: &str) -> String {
    format!("CONCAT(':',{database},':',{object})")
}

/// The error of a lock that isn't free at once is caught here. Every other error leaves the batch as it does without
/// this part. Both ways set the wait for a lock back to what it is in every read.
///
/// Nothing here may sort. SQL Server gives memory for a sort before the statement begins, and this also has to answer
/// while sessions wait for memory.
fn each(objects: &str, ask: &str) -> String {
    format!(
        r#"DECLARE @modules varchar(max)=ISNULL(({objects} FOR XML PATH('')),''),@changing varchar(max)='',
 @module varchar(131),@probes int={MOST_OBJECTS},@object int;
SET LOCK_TIMEOUT 0;
WHILE @modules<>'' AND @probes>0
BEGIN
 SET @module=LEFT(@modules,CHARINDEX('.',@modules));
 SET @modules=REPLACE(@modules,@module,'');
 SET @probes-=1;
 BEGIN TRY
  {ask};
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

/// Whether the read can ask for the text of this handle, or for this name, without waiting for a lock.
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
