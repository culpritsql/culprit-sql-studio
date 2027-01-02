//! Which procedures, functions, triggers and other objects a session is changing right now.
//!
//! sys.dm_exec_sql_text, OBJECT_NAME and some others wait for a lock while an ALTER is open. A read that calls them for
//! many rows then loses all of its rows because of one object. So such a read first asks for each object alone, without
//! waiting, and leaves out the ones that are being changed.
use crate::session::LOCK_WAIT_AFTER_A_GUARD_MS;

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
    each(&joined(&format!("SELECT q.handle+'.' FROM({handles}) q WHERE q.handle LIKE '03%'")), ASK_FOR_ITS_TEXT)
}

/// The same for a caller that lists the modules itself. `modules` is a parameter with their handles, each once and with a
/// point behind it.
pub fn probe_listed(modules: &str) -> String {
    each(modules, ASK_FOR_ITS_TEXT)
}

const ASK_FOR_ITS_TEXT: &str =
    "SELECT @object=objectid FROM sys.dm_exec_sql_text(CONVERT(varbinary(64),LEFT(@module,LEN(@module)-1),2))";

/// The rows of a SELECT, one after the other.
fn joined(rows: &str) -> String {
    format!("({rows} FOR XML PATH(''))")
}

/// The same for a batch that reads names with OBJECT_NAME. `objects` is a SELECT with `database_id` and `object_id`.
/// Only the names of other databases need it: those of the current one are in sys.objects, which doesn't wait.
pub fn probe_names(objects: &str) -> String {
    each(
        &joined(&format!("SELECT {}+'.' FROM({objects}) q", named("q.database_id", "q.object_id"))),
        &ask_for_its_name(),
    )
}

/// The same for a caller that lists the objects itself. `objects` is a parameter with the text of [`listed_names`].
pub fn probe_listed_names(objects: &str) -> String {
    each(objects, &ask_for_its_name())
}

/// A database and an object each, as [`named`] writes them, with a point behind it.
pub fn listed_names(objects: impl IntoIterator<Item = (u32, i32)>) -> String {
    objects.into_iter().map(|(database, object)| format!(":{database}:{object}.")).collect()
}

fn ask_for_its_name() -> String {
    let second = "CHARINDEX(':',@module,2)";
    format!(
        "SET @object=LEN(OBJECT_NAME(SUBSTRING(@module,{second}+1,LEN(@module)-{second}-1),\
         SUBSTRING(@module,2,{second}-2)))"
    )
}

/// What [`readable`] takes for an object that [`probe_names`] or [`probe_listed_names`] asked about.
pub fn named(database: &str, object: &str) -> String {
    format!("CONCAT(':',{database},':',{object})")
}

/// Nothing here may sort. SQL Server gives memory for a sort before the statement begins, and this also has to answer
/// while sessions wait for memory.
fn each(objects: &str, ask: &str) -> String {
    format!(
        r#"DECLARE @modules varchar(max)=ISNULL({objects},''),@changing varchar(max)='',
 @module varchar(131),@probes int={MOST_OBJECTS},@object int;
WHILE @modules<>'' AND @probes>0
BEGIN
 SET @module=LEFT(@modules,CHARINDEX('.',@modules));
 SET @modules=REPLACE(@modules,@module,'');
 SET @probes-=1;
{ask}END;
"#,
        ask = alone(ask, "SET @changing+=@module"),
    )
}

/// One statement that doesn't wait for a lock. While somebody changes an object that it needs, `otherwise` runs instead.
///
/// Every other error leaves the batch, as it does without this part. Every way sets the wait for a lock back.
pub fn alone(statement: &str, otherwise: &str) -> String {
    format!(
        r#"SET LOCK_TIMEOUT 0;
BEGIN TRY
 {statement};
END TRY
BEGIN CATCH
 IF ERROR_NUMBER()<>1222 BEGIN SET LOCK_TIMEOUT {LOCK_WAIT_AFTER_A_GUARD_MS}; THROW; END;
 {otherwise};
END CATCH;
SET LOCK_TIMEOUT {LOCK_WAIT_AFTER_A_GUARD_MS};
"#
    )
}

/// Statements that read the texts and the plans of a few statements into `@bodies`. `statements` is a SELECT with the
/// ordinal, sql_handle, plan_handle, begin and end of each.
///
/// Each text and each plan is read alone. A plan also waits while somebody changes a table that it uses, or waits to
/// change it. The text is there then, and only the plan is missing.
pub fn bodies(statements: &str) -> String {
    let text = alone(
        "UPDATE b SET text=t.text,dbid=t.dbid,objectid=t.objectid,number=t.number,encrypted=t.encrypted FROM @bodies b \
         CROSS APPLY(SELECT TOP (1) * FROM sys.dm_exec_sql_text(b.sql_handle)) t WHERE b.ordinal=@next \
         OPTION(MAXDOP 1,LOOP JOIN)",
        "UPDATE @bodies SET text_changing=1 WHERE ordinal=@next",
    );
    let plan = alone(
        "UPDATE b SET query_plan=p.query_plan,plan_dbid=p.dbid FROM @bodies b CROSS APPLY(SELECT TOP (1) * \
         FROM sys.dm_exec_text_query_plan(b.plan_handle,b.begins,b.ends)) p WHERE b.ordinal=@next \
         OPTION(MAXDOP 1,LOOP JOIN)",
        "UPDATE @bodies SET plan_changing=1 WHERE ordinal=@next",
    );
    format!(
        r#"DECLARE @bodies TABLE(ordinal int PRIMARY KEY,sql_handle varbinary(64),plan_handle varbinary(64),begins int,ends int,
 text nvarchar(max),dbid smallint,objectid int,number smallint,encrypted bit,text_changing bit NOT NULL DEFAULT 0,
 query_plan nvarchar(max),plan_dbid smallint,plan_changing bit NOT NULL DEFAULT 0);
INSERT @bodies(ordinal,sql_handle,plan_handle,begins,ends) {statements};
DECLARE @next int=(SELECT MIN(ordinal) FROM @bodies);
WHILE @next IS NOT NULL
BEGIN
{text}{plan} SET @next=(SELECT MIN(ordinal) FROM @bodies WHERE ordinal>@next);
END;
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
