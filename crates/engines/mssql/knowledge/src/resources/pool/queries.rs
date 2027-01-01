//! SQL Server's closed pool membership and configuration projections.
use crate::activity::reads::visibility::MISSING_RIGHT_ERRORS;
use crate::rights::database_right;

const MEMBERSHIP_FROM: &str =
    "FROM sys.database_service_objectives s JOIN sys.databases d ON s.database_id=d.database_id WHERE d.name=DB_NAME()";
fn identity_query(extra_columns: &str) -> String {
    identity_projection(
        extra_columns,
        "membership.elastic_pool_name",
        &format!(" CROSS JOIN (SELECT s.elastic_pool_name {MEMBERSHIP_FROM}) membership"),
    )
}
fn identity_projection(extra_columns: &str, pool_name: &str, membership_relation: &str) -> String {
    format!(
        r#"SELECT /* culprit */ g.server_name,
 CONVERT(varchar(36),g.logical_database_guid) AS incarnation,
 CONVERT(varchar(36),g.physical_database_guid) AS physical_incarnation,
 CAST(DATABASEPROPERTYEX(DB_NAME(),'Updateability') AS nvarchar(32)) AS updateability,
 {pool_name} AS pool_name,
 g.cpu_limit,g.dtu_limit,CONVERT(varchar(40),SYSUTCDATETIME(),126)+'Z' AS observed_at{extra_columns}
FROM sys.dm_user_db_resource_governance g{membership_relation}
WHERE g.database_id=DB_ID() AND g.database_name=DB_NAME()
OPTION(MAXDOP 1)"#
    )
}

// Azure SQL documents this effective-permission query in the connected user database; a missing row stays NULL.
// https://learn.microsoft.com/en-us/azure/azure-sql/database/security-server-roles#c-complete-example-add-a-login-to-a-server-level-role-retrieve-metadata-for-role-membership-and-permissions-and-run-a-test-query
// https://learn.microsoft.com/en-us/sql/relational-databases/system-functions/sys-fn-my-permissions-transact-sql
const CURRENT_COLUMNS: &str = concat!(
    ",DB_ID() AS selected_database_id,g.database_id,g.database_name,CONVERT(int,SERVERPROPERTY('EngineEdition')) AS pool_engine_edition,CONVERT(nvarchar(64),DATABASEPROPERTYEX(DB_NAME(),'Edition')) AS native_tier,(SELECT TOP (1) CAST(1 AS int) FROM sys.fn_my_permissions(NULL,N'SERVER') granted_permission WHERE granted_permission.permission_name=N'VIEW SERVER PERFORMANCE STATE') AS server_performance_state,",
    database_right!("'VIEW DEFINITION'"),
    " AS metadata_visibility"
);

// Fixed user-resource-pool columns; database/workload-group limits are deliberately separate.
// https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-user-db-resource-governor-azure-sql-database
pub const SETTINGS_LAYOUT_SQL: &str = r#"SELECT TOP(7) /* culprit */ name,system_type_id FROM sys.all_columns
WHERE object_id=OBJECT_ID(N'sys.dm_user_db_resource_governance')
AND name IN(N'min_cpu',N'max_cpu',N'cap_cpu',N'min_memory',N'max_memory',N'pool_max_io')"#;
const SETTINGS_COLUMNS: &str = ",DB_ID() AS selected_database_id,g.database_id,g.min_cpu,g.max_cpu,g.cap_cpu,g.min_memory,g.max_memory,g.pool_max_io";

// Optional elastic membership has narrower documented visibility than the governance DMV. Both catalog reads
// remain in the same original dispatch; no denied/hidden membership can become a known unpooled result.
// https://learn.microsoft.com/sql/relational-databases/system-catalog-views/sys-database-service-objectives-azure-sql-database
fn settings_query(extra_columns: &str) -> String {
    let assignment = crate::sql_parameter::nested_sql(&format!(
        "SELECT /* culprit */ @rows=COUNT(*),@pool=MAX(native.elastic_pool_name) FROM (SELECT TOP(2) s.elastic_pool_name {MEMBERSHIP_FROM}) native OPTION(MAXDOP 1)"
    ));
    let projection = identity_projection(
        &format!(",g.database_name,@culprit_membership_visibility AS elastic_pool_visibility{extra_columns}"),
        "@culprit_pool_name",
        "",
    );
    format!(
        r#"DECLARE /* culprit */ @culprit_membership_rows int=0,@culprit_pool_name nvarchar(128)=NULL,
 @culprit_membership_visibility int=1;
BEGIN TRY
 IF OBJECT_ID(N'sys.database_service_objectives') IS NOT NULL
 BEGIN
  EXEC sys.sp_executesql {assignment},N'@rows int OUTPUT,@pool nvarchar(128) OUTPUT',
   @rows=@culprit_membership_rows OUTPUT,@pool=@culprit_pool_name OUTPUT;
  IF @culprit_membership_rows=1 SET @culprit_membership_visibility=0;
 END;
END TRY
BEGIN CATCH
 IF ERROR_NUMBER() NOT IN(208,{MISSING_RIGHT_ERRORS}) THROW;
 SET @culprit_membership_visibility=CASE WHEN ERROR_NUMBER() IN({MISSING_RIGHT_ERRORS}) THEN 2 ELSE 1 END;
END CATCH;
IF @culprit_membership_visibility<>0 SET @culprit_pool_name=NULL;
{projection}"#
    )
}

pub fn pool_identity_query() -> String {
    identity_query("")
}

pub fn current_pool_identity_query() -> String {
    identity_query(CURRENT_COLUMNS)
}

pub fn pool_settings_membership_query() -> String {
    settings_query("")
}

pub fn pool_current_settings_query() -> String {
    settings_query(SETTINGS_COLUMNS)
}
