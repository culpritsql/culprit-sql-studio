// Stable templates and bound parameters keep page values out of SQL text and the plan-cache key.
pub const EDITION: &str = "SELECT /* culprit */ CAST(SERVERPROPERTY('EngineEdition') AS int) AS edition";
pub fn options() -> String {
    options_with_context("", "")
}

pub fn options_with_context(context_columns: &str, execution_parameters: &str) -> String {
    super::options::query(context_columns, execution_parameters)
}
pub const REPLICAS: &str = "SELECT TOP (101) /* culprit */ replica_group_id,role_type,replica_name FROM sys.query_store_replicas ORDER BY replica_group_id,role_type,replica_name OPTION (MAXDOP 1)";
pub const MAX_PLAN: &str =
    "SELECT TOP (1) /* culprit */ plan_id FROM sys.query_store_plan ORDER BY plan_id DESC OPTION (MAXDOP 1)";
macro_rules! query_identity_columns {
    ($query_id:literal) => {
        $crate::query_store::reads::catalog_sql::query_identity_columns!($query_id, "q", "")
    };
    ($query_id:literal, $query_alias:literal, $prefix:literal) => {
        concat!(
            $query_id,
            " AS ",
            $prefix,
            "query_id,",
            $query_alias,
            ".context_settings_id AS ",
            $prefix,
            "context_settings_id,",
            $query_alias,
            ".object_id AS ",
            $prefix,
            "object_id,",
            "CONVERT(varchar(16),",
            $query_alias,
            ".query_hash,2) AS ",
            $prefix,
            "query_hash,",
            "CONVERT(varchar(40),",
            $query_alias,
            ".initial_compile_start_time,127) AS ",
            $prefix,
            "query_initial_compile_at"
        )
    };
}
pub(super) use query_identity_columns;

macro_rules! plan_identity_columns {
    ($plan_alias:literal, $prefix:literal) => {
        concat!(
            $plan_alias,
            ".plan_id AS ",
            $prefix,
            "definition_plan_id,",
            "CONVERT(varchar(16),",
            $plan_alias,
            ".query_plan_hash,2) AS ",
            $prefix,
            "plan_hash,",
            "CONVERT(varchar(40),",
            $plan_alias,
            ".initial_compile_start_time,127) AS ",
            $prefix,
            "plan_initial_compile_at"
        )
    };
}
pub(super) use plan_identity_columns;

macro_rules! definition_columns {
    () => {
        concat!(query_identity_columns!("q.query_id"), ",", plan_identity_columns!("p", ""), "\n")
    };
}

#[derive(Clone, Copy)]
pub enum HistoryStep {
    First,
    Continue,
}

impl HistoryStep {
    fn predicate(self, partitioned: bool) -> &'static str {
        match (self, partitioned) {
            (Self::First, _) => "",
            (Self::Continue, false) => " AND r.plan_id>=@P3 AND r.plan_id<@P4",
            (Self::Continue, true) => {
                " AND r.plan_id>=@P3 AND r.plan_id<@P4 AND (r.plan_id>@P3 OR r.replica_group_id>=@P5)"
            }
        }
    }
}

fn history_population(layout: &super::layout::NativeLayout) -> super::replicas::Population {
    if layout.partitioned { super::replicas::Population::AllGroups } else { super::replicas::Population::Unpartitioned }
}

// Bound the native rows before looking up definition identities. The cursor advances only after every row of a plan
// and replica has arrived, so a page holds all parts of each count, next to each other.
fn history_page(relation: &str, step: HistoryStep, partitioned: bool) -> String {
    let predicate = step.predicate(partitioned);
    let replica = if partitioned { ",r.replica_group_id" } else { "" };
    format!(
        r#"FROM (SELECT TOP (@P1) r.* FROM {relation} r
 WHERE r.runtime_stats_interval_id=@P2{predicate}
 ORDER BY r.plan_id{replica}) r
LEFT JOIN sys.query_store_plan p ON p.plan_id=r.plan_id
LEFT JOIN sys.query_store_query q ON q.query_id=p.query_id"#
    )
}
pub fn runtime(step: HistoryStep, layout: &super::layout::NativeLayout) -> String {
    let population = history_population(layout);
    let forcing = population.forcing("CAST(p.is_forced_plan AS int)");
    let population = population.projection("r");
    let metrics = crate::query_store::runtime_fields::columns(layout);
    let relation = super::runtime::relation(false);
    let page_server = super::page_server::columns(layout.page_server_reads, "r");
    let definitions = definition_columns!();
    let page = history_page("culprit_runtime", step, layout.partitioned);
    let group_order = if layout.partitioned { ",r.replica_group_id" } else { "" };
    format!(
        r#"{relation}
SELECT /* culprit */ r.plan_id,{population},r.execution_type,
 count_executions,{metrics},
{page_server},
 CONVERT(varchar(40),first_execution_time,127) AS first_execution_at,
 CONVERT(varchar(40),r.last_execution_time,127) AS last_execution_at,
 {forcing} AS is_forced,
{definitions}{page}
ORDER BY r.plan_id{group_order},r.execution_type OPTION(MAXDOP 1)"#
    )
}
pub fn waits(step: HistoryStep, layout: &super::layout::NativeLayout) -> String {
    let population = history_population(layout).projection("r");
    let relation = super::waits::RELATION;
    let definitions = definition_columns!();
    let page = history_page("culprit_waits", step, layout.partitioned);
    let group_order = if layout.partitioned { ",r.replica_group_id" } else { "" };
    format!(
        r#"{relation}
SELECT /* culprit */ r.plan_id,{population},r.execution_type,
 wait_category,wait_category_desc,execution_type_desc,
 total_query_wait_time_ms,avg_query_wait_time_ms,min_query_wait_time_ms,max_query_wait_time_ms,
 last_query_wait_time_ms,stdev_query_wait_time_ms,
{definitions}{page}
ORDER BY r.plan_id{group_order},r.execution_type,r.wait_category OPTION(MAXDOP 1)"#
    )
}

pub mod definitions;

/// Query Store's queries behind the database's missing-index requests: the optimizer's request groups name the
/// query_hash of each query that asked. SQL Server 2019 is the first one that knows them, and an older one answers with a row
/// that names nothing. DMVs and Query Store's catalog only.
pub const MISSING_INDEX_ASKERS_SQL: &str = concat!(
    crate::catalog::sql::database_missing_index_groups!(),
    "IF OBJECT_ID(N'sys.dm_db_missing_index_group_stats_query') IS NULL
    SELECT /* culprit */ CAST(NULL AS bigint) AS query_id
    ELSE SELECT /* culprit */ TOP (@P1) qsq.query_id FROM sys.query_store_query qsq JOIN (SELECT DISTINCT q.query_hash
    FROM sys.dm_db_missing_index_group_stats_query q JOIN @groups mig ON mig.group_handle=q.group_handle
    ) requests ON requests.query_hash = qsq.query_hash
    ORDER BY qsq.last_execution_time DESC, qsq.query_id ASC OPTION(MAXDOP 1)"
);

/// Reusable typed projections for native diagnostics and selected execution identity.
pub const QUERY_IDENTITY_COLUMNS: &str = query_identity_columns!("q.query_id");
pub const QUERY_AND_PLAN_IDENTITY_COLUMNS: &str =
    concat!(query_identity_columns!("q.query_id"), ",", plan_identity_columns!("p", ""));
pub const RETAINED_QUERY_IDENTITY_COLUMNS: &str = query_identity_columns!("q.query_id", "q", "query_store_");
pub const RETAINED_PLAN_IDENTITY_COLUMNS: &str = plan_identity_columns!("p", "query_store_");

pub fn edition(detail: crate::database_identity::GovernanceProjection) -> String {
    match detail {
        crate::database_identity::GovernanceProjection::Identity => EDITION.to_owned(),
        crate::database_identity::GovernanceProjection::ConfiguredLogRates => format!(
            "SELECT /* culprit */ native.edition,{} AS configured_log_rate_capability FROM ({}) native \
             OPTION(MAXDOP 1)",
            crate::resources::log_rates::CAPABILITY,
            EDITION
        ),
    }
}
