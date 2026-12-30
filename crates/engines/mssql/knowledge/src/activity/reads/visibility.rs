//! Positive native permission checks do not infer authority from an endpoint or login label.
use crate::rights::database_right;
use culprit_model::{Error, ErrorCode, i18n::Message, message};

/// The right that shows what belongs to the whole server: its workers, tasks, running plans and their tempdb pages.
pub fn missing_right() -> Message {
    message!("view.mssql_rights.server_state")
}

/// A refused read names the right that is missing.
pub fn refused(error: Error) -> Error {
    if error.code == ErrorCode::PermissionDenied { error.with_hint(missing_right()) } else { error }
}

/// The errors with which SQL Server refuses a read because the login lacks a right. This is the only list of them, for
/// SQL and for Rust. What each message says is missing:
/// - 229: a right on an object
/// - 230: a right on a column
/// - 262: a right in the database, for example `SHOWPLAN`
/// - 297 and 15247: the permission to do this, without the name of a right
/// - 300: a right on the server or on the whole database, for example `VIEW SERVER STATE`
/// - 371: an external policy action or a right; SQL Server 2025 answers `sys.dm_exec_sql_text` with it
///
/// A number belongs here only if its message says this and nothing else. 916 doesn't: the login isn't let into the
/// database at all, and no right of a read changes that.
/// https://learn.microsoft.com/sql/relational-databases/errors-events/database-engine-events-and-errors-0-to-999
macro_rules! missing_right_errors {
    () => {
        "229,230,262,297,300,371,15247"
    };
}
pub(crate) use missing_right_errors;
pub const MISSING_RIGHT_ERRORS: &str = missing_right_errors!();

pub fn is_missing_right(error: i64) -> bool {
    MISSING_RIGHT_ERRORS.split(',').any(|known| known.parse::<i64>() == Ok(error))
}

/// Azure SQL Database asks for the role on the server only in elastic pools and on Basic, S0 and S1.
/// CONTROL SERVER is here for an administrator, who sees everything without the role. Culprit never tells anybody to grant it.
pub const SERVER_STATE: &str = concat!(
    r#"CASE WHEN CAST(SERVERPROPERTY('EngineEdition') AS int)=5 THEN
  CASE WHEN IS_SRVROLEMEMBER('##MS_ServerStateReader##')=1
    OR HAS_PERMS_BY_NAME(NULL,NULL,'VIEW SERVER STATE')=1
    OR HAS_PERMS_BY_NAME(NULL,NULL,'CONTROL SERVER')=1 THEN 1
   WHEN NULLIF(CONVERT(nvarchar(32),DATABASEPROPERTYEX(DB_NAME(),'ServiceObjective')),'') IS NOT NULL
    AND CONVERT(nvarchar(32),DATABASEPROPERTYEX(DB_NAME(),'ServiceObjective')) NOT IN('Basic','S0','S1','ElasticPool','System')
    AND "#,
    database_right!("'VIEW DATABASE STATE'"),
    r#"=1 THEN 1 ELSE 0 END
 WHEN CAST(PARSENAME(CONVERT(varchar(128),SERVERPROPERTY('ProductVersion')),4) AS int)>=16
  THEN CASE WHEN HAS_PERMS_BY_NAME(NULL,NULL,'VIEW SERVER PERFORMANCE STATE')=1 THEN 1 ELSE 0 END
 ELSE CASE WHEN HAS_PERMS_BY_NAME(NULL,NULL,'VIEW SERVER STATE')=1 THEN 1 ELSE 0 END END"#
);

/// The same question for what one database says about itself. There a right on the database is enough everywhere.
pub const DATABASE_STATE: &str = concat!(
    "CASE WHEN CAST(SERVERPROPERTY('EngineEdition') AS int) NOT IN(5,8)
  AND CAST(PARSENAME(CONVERT(varchar(128),SERVERPROPERTY('ProductVersion')),4) AS int)>=16
  THEN ",
    database_right!("'VIEW DATABASE PERFORMANCE STATE'"),
    "
  ELSE ",
    database_right!("'VIEW DATABASE STATE'"),
    " END"
);

/// Only these native instance views document the unfiltered request and connection population needed
/// to identify an idle session. Azure SQL Database's public request contract is connection-scoped;
/// neither an Azure role, service tier nor a successful permission call proves the stronger population.
pub fn connection_scope() -> &'static str {
    "CASE WHEN CAST(SERVERPROPERTY('EngineEdition') AS int) IN(2,3,4,8) AND CAST(PARSENAME(CONVERT(varchar(128),SERVERPROPERTY('ProductVersion')),4) AS int)>=11 THEN CAST(1 AS bit) WHEN CAST(SERVERPROPERTY('EngineEdition') AS int)=5 THEN CAST(0 AS bit) ELSE CAST(NULL AS bit) END"
}

/// The unchanged task positive-admission expression is reused only inside a documented instance scope.
/// Native permission NULL is retained independently from a rejected or unknown population scope.
pub fn connections() -> String {
    format!(
        r#"CASE WHEN @idle_connection_scope=1 THEN
 CASE WHEN ({SERVER_STATE})=1 THEN CAST(1 AS bit)
 WHEN CAST(PARSENAME(CONVERT(varchar(128),SERVERPROPERTY('ProductVersion')),4) AS int)>=16
  THEN CONVERT(bit,HAS_PERMS_BY_NAME(NULL,NULL,'VIEW SERVER PERFORMANCE STATE'))
 ELSE CONVERT(bit,HAS_PERMS_BY_NAME(NULL,NULL,'VIEW SERVER STATE')) END
 ELSE CAST(NULL AS bit) END"#
    )
}
