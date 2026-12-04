//! Native log-rate projections have a common column roster.
use crate::row::{NativeRow, integer, invalid_data, optional_integer, optional_text};
use culprit_model::{Result, UtcInstant};

pub const COLUMNS: &str = "database_id AS configured_log_database_id,primary_group_id AS configured_log_group_id,primary_max_log_rate AS configured_log_workload_group,pool_max_log_rate AS configured_log_resource_pool,instance_max_log_rate AS configured_log_instance";
pub const CLOCK: &str = "CONVERT(varchar(40),SYSUTCDATETIME(),126)+'Z' AS configured_log_observed_at";
/// Only the requested system-view object and four fixed native columns are inspected. Hidden or changed
/// metadata cannot authorize a SQL projection which would erase otherwise readable query history.
pub const CAPABILITY: &str = "CASE WHEN (SELECT COUNT_BIG(*) FROM sys.all_columns WHERE object_id=OBJECT_ID(N'sys.dm_user_db_resource_governance') AND ((name IN(N'primary_max_log_rate',N'pool_max_log_rate',N'instance_max_log_rate') AND system_type_id=TYPE_ID(N'bigint')) OR (name=N'primary_group_id' AND system_type_id=TYPE_ID(N'int'))))=4 THEN 1 ELSE 0 END";

pub fn capability(row: &NativeRow) -> Result<bool> {
    match integer(row, "configured_log_rate_capability")? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(invalid_data()),
    }
}

pub fn declaration() -> &'static str {
    ",@culprit_log_database_id int=NULL,@culprit_log_group_id int=NULL,@culprit_log_workload_group bigint=NULL,@culprit_log_resource_pool bigint=NULL,@culprit_log_instance bigint=NULL"
}

pub fn assignment() -> &'static str {
    ",@culprit_log_database_id=MIN(native.configured_log_database_id),@culprit_log_group_id=MIN(native.configured_log_group_id),@culprit_log_workload_group=MIN(native.configured_log_workload_group),@culprit_log_resource_pool=MIN(native.configured_log_resource_pool),@culprit_log_instance=MIN(native.configured_log_instance)"
}

pub fn columns() -> &'static str {
    ",@culprit_log_database_id AS configured_log_database_id,@culprit_log_group_id AS configured_log_group_id,@culprit_log_workload_group AS configured_log_workload_group,@culprit_log_resource_pool AS configured_log_resource_pool,@culprit_log_instance AS configured_log_instance"
}

pub struct LogRatePoint {
    pub observed_at: Option<UtcInstant>,
    pub database_id: u32,
    pub group_id: Option<u32>,
    pub workload_group: Option<u64>,
    pub resource_pool: Option<u64>,
    pub instance: Option<u64>,
}

impl LogRatePoint {
    pub fn decode(row: &NativeRow, clock: &str) -> Result<Self> {
        let database_id = database_id(integer(row, "configured_log_database_id")?)?;
        let group_id = optional_integer(row, "configured_log_group_id")?.map(narrow_id).transpose()?;
        let count = |column| optional_integer(row, column).map(|value| value.map(|count| count as u64));
        Ok(Self {
            observed_at: optional_text(row, clock)?.map(|at| UtcInstant::parse(&at)).transpose()?,
            database_id,
            group_id,
            workload_group: count("configured_log_workload_group")?,
            resource_pool: count("configured_log_resource_pool")?,
            instance: count("configured_log_instance")?,
        })
    }
}

fn narrow_id(value: i64) -> Result<u32> {
    i32::try_from(value).ok().filter(|value| *value >= 0).map(|value| value as u32).ok_or_else(invalid_data)
}

fn database_id(value: i64) -> Result<u32> {
    narrow_id(value).and_then(|value| if value == 0 { Err(invalid_data()) } else { Ok(value) })
}
