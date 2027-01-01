//! Optional SQL Server17+ tempdb data governance comes from the selected original grant's group and pool.
//! The same SELECT/inventory owns these rows; nullable stored limits are never effective enforcement proof.
use super::*;

const OBJECT: &str = "sys.dm_resource_governor_workload_groups";
const STORED_OBJECT: &str = "sys.resource_governor_workload_groups";
pub use crate::activity::supports_workload_group as supports_platform;
use crate::activity::{WORKLOAD_GROUP_EDITIONS as NATIVE_EDITIONS, WORKLOAD_GROUP_MIN_MAJOR as MIN_NATIVE_MAJOR};
use crate::rights::EVERY_OBJECT_OF_THE_SERVER;

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

const KEYS: &[&str] = &["group_id", "pool_id"];

pub struct Field {
    pub name: &'static str,
    /// Returns whether the server had a value.
    read: fn(&mut MssqlWorkloadGroupTempdbObservation, &NativeRow, &str) -> Result<bool, RowError>,
}

pub const FIELDS: &[Field] = &[
    Field {
        name: "statistics_start_time",
        read: |group, row, name| fields::set(&mut group.statistics_started_without_offset, optional_text(row, name)?),
    },
    Field {
        name: "tempdb_data_space_kb",
        read: |group, row, name| fields::set(&mut group.current_kibibytes, optional_count(row, name)?),
    },
    Field {
        name: "peak_tempdb_data_space_kb",
        read: |group, row, name| fields::set(&mut group.peak_kibibytes, optional_count(row, name)?),
    },
    Field {
        name: "total_tempdb_data_limit_violation_count",
        read: |group, row, name| fields::set(&mut group.limit_violations, optional_count(row, name)?),
    },
];
pub const LIMITS: &[&str] = &["group_max_tempdb_data_mb", "group_max_tempdb_data_percent"];
pub const COLUMN_COUNT: usize = KEYS.len() + FIELDS.len() + KEYS.len() + LIMITS.len();

pub fn names() -> impl Iterator<Item = &'static str> {
    KEYS.iter().copied().chain(FIELDS.iter().map(|field| field.name))
}
pub fn limit_names() -> impl Iterator<Item = &'static str> {
    KEYS.iter().copied().chain(LIMITS.iter().copied())
}
pub fn inventory_name(name: &str) -> String {
    format!("workload_group.{name}")
}
pub fn limit_inventory_name(name: &str) -> String {
    format!("workload_group_limits.{name}")
}
pub fn alias(name: &str) -> String {
    format!("workload_group_{name}")
}
pub fn limit_alias(name: &str) -> String {
    format!("workload_group_limits_{name}")
}

pub fn qualified_scope(owner: &crate::local_source::Context, shared_scope: bool) -> bool {
    shared_scope && supports_platform(owner.activity.edition, owner.activity.major)
}

pub fn inventory_sql() -> String {
    let columns = fields::inventory_columns(OBJECT, "workload_group.", names());
    let limits = fields::inventory_columns(STORED_OBJECT, "workload_group_limits.", limit_names());
    let editions = NATIVE_EDITIONS.iter().map(i64::to_string).collect::<Vec<_>>().join(",");
    let admitted = format!(
        "TRY_CONVERT(int,SERVERPROPERTY('EngineEdition')) IN({editions}) AND TRY_CONVERT(int,SERVERPROPERTY('ProductMajorVersion'))>={MIN_NATIVE_MAJOR} AND HAS_PERMS_BY_NAME(NULL,NULL,'VIEW SERVER PERFORMANCE STATE')=1"
    );
    format!(
        "{columns} AND {admitted} UNION ALL {limits} AND {admitted} AND HAS_PERMS_BY_NAME(NULL,NULL,'{EVERY_OBJECT_OF_THE_SERVER}')=1"
    )
}

pub fn is_inventory_name(name: &str) -> bool {
    names().any(|field| inventory_name(field) == name) || is_limit(name)
}

pub fn is_limit(name: &str) -> bool {
    limit_names().any(|field| limit_inventory_name(field) == name)
}

pub struct Layout {
    available: bool,
    stored_limits: bool,
    limits_need: Option<&'static str>,
}
impl Layout {
    pub fn from_inventory(columns: &BTreeSet<String>, shared_scope: bool) -> Self {
        let available = shared_scope && names().all(|name| columns.contains(&inventory_name(name)));
        let is_listed = |name: &str| columns.contains(&limit_inventory_name(name));
        Self {
            available,
            stored_limits: available && limit_names().all(is_listed),
            // The inventory lists none of these columns to a login without the right.
            limits_need: (available && !limit_names().any(is_listed)).then_some(EVERY_OBJECT_OF_THE_SERVER),
        }
    }

    pub fn joins(&self) -> &'static str {
        match (self.available, self.stored_limits) {
            (false, _) => "",
            (true, false) => {
                "LEFT JOIN sys.dm_resource_governor_workload_groups wg ON wg.group_id=mg.group_id AND wg.pool_id=mg.pool_id"
            }
            (true, true) => {
                "LEFT JOIN sys.dm_resource_governor_workload_groups wg ON wg.group_id=mg.group_id AND wg.pool_id=mg.pool_id LEFT JOIN sys.resource_governor_workload_groups wc ON wc.group_id=wg.group_id AND wc.pool_id=wg.pool_id"
            }
        }
    }

    pub fn projection(&self) -> String {
        let counters = names().map(|name| {
            let value = match (self.available, name) {
                (true, "statistics_start_time") => {
                    "CONVERT(varchar(40),CAST(wg.statistics_start_time AS datetime2),126)".into()
                }
                (true, _) => format!("wg.[{name}]"),
                (false, "statistics_start_time") => "CAST(NULL AS varchar(40))".into(),
                _ => "CAST(NULL AS bigint)".into(),
            };
            format!("{value} AS {}", alias(name))
        });
        let limits = limit_names().map(|name| {
            let value = if self.stored_limits { format!("wc.[{name}]") } else { "CAST(NULL AS float)".into() };
            format!("{value} AS {}", limit_alias(name))
        });
        counters.chain(limits).collect::<Vec<_>>().join(",")
    }

    pub fn decode(&self, row: &NativeRow, grant: &mut NativeExecutionGrant) -> Result<(), RowError> {
        if !self.available {
            return Ok(());
        }
        let group = optional_counter(row, &alias("group_id"))?;
        let pool = optional_counter(row, &alias("pool_id"))?;
        for (name, value) in [("group_id", &group), ("pool_id", &pool)] {
            fields::record_column(grant, inventory_name(name), value.is_none());
        }
        let mut observation = MssqlWorkloadGroupTempdbObservation {
            group_id: group.clone().unwrap_or_default(),
            pool_id: pool.clone().unwrap_or_default(),
            statistics_started_without_offset: None,
            current_kibibytes: None,
            peak_kibibytes: None,
            limit_violations: None,
            stored_limits: None,
            limits_need: self.limits_need.map(Into::into),
        };
        let mut has_value = false;
        for field in FIELDS {
            let known = (field.read)(&mut observation, row, &alias(field.name))?;
            has_value |= known;
            fields::record_column(grant, inventory_name(field.name), !known);
        }
        match (&group, &pool) {
            (None, None) if !has_value => return Ok(()),
            (Some(group), Some(pool)) if group == "0" || pool == "0" => return Ok(()),
            (Some(_), Some(_)) if observation.is_valid() && observation.matches_grant(grant) => {}
            _ => return Err(invalid_data().into()),
        }
        if self.stored_limits {
            observation.stored_limits = stored_limits(row, grant, &observation)?;
        }
        grant.workload_group_tempdb = Some(observation);
        Ok(())
    }
}

fn stored_limits(
    row: &NativeRow,
    grant: &mut NativeExecutionGrant,
    group: &MssqlWorkloadGroupTempdbObservation,
) -> Result<Option<MssqlStoredTempdbDataLimits>, RowError> {
    let group_id = optional_counter(row, &limit_alias("group_id"))?;
    let pool_id = optional_counter(row, &limit_alias("pool_id"))?;
    let fixed = crate::row::optional_nonnegative_number(row, &limit_alias(LIMITS[0]))?.map(|value| value.to_string());
    let percent = crate::row::optional_nonnegative_number(row, &limit_alias(LIMITS[1]))?.map(|value| value.to_string());
    for (name, value) in [("group_id", &group_id), ("pool_id", &pool_id), (LIMITS[0], &fixed), (LIMITS[1], &percent)] {
        fields::record_column(grant, limit_inventory_name(name), value.is_none());
    }
    let limits = MssqlStoredTempdbDataLimits { fixed_mebibytes: fixed, percent };
    match (group_id, pool_id) {
        (None, None) if limits.fixed_mebibytes.is_none() && limits.percent.is_none() => Ok(None),
        (Some(group_id), Some(pool_id))
            if group_id == group.group_id && pool_id == group.pool_id && limits.is_valid() =>
        {
            Ok(Some(limits))
        }
        _ => Err(invalid_data().into()),
    }
}

#[cfg(test)]
mod tests;
