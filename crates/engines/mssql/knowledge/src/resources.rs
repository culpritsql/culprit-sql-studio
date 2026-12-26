//! One native field projection per source, shared by scans, admission and retained-history capture.
pub mod reads;
pub const MSSQL_SCHEDULER_OBJECT: &str = "sys.dm_os_schedulers";
pub const MSSQL_MEMORY_CLERK_OBJECT: &str = "sys.dm_os_memory_clerks";

pub mod counter_capture;
pub mod counter_samples;
pub mod database_history;
pub mod files;
pub mod history;
pub mod instance;
mod load_check;
pub mod log_rates;
pub mod managed_instance;
pub mod memory_clerks;
pub mod numa_nodes;
pub mod performance;
pub mod pool;
pub mod processor;
pub mod processor_capture;
pub mod readable_history;
pub mod sample;
pub mod session_read;
pub mod space;
pub mod tempdb_metadata_memory;

/// A shared owner actually observed from this connection, with the native capabilities needed for recipe discovery.
pub struct DiscoveredResource {
    pub identity: culprit_model::SharedResourceIdentity,
    pub observed_at: String,
    pub engine_edition: i64,
    pub instance_system_health_supported: Option<bool>,
}

impl DiscoveredResource {
    /// Deadlock history depends on the `system_health` Extended Events session; an explicit `false` withdraws it,
    /// while `None` keeps registered discovery routes intact.
    fn supports_deadlock_history(&self) -> bool {
        self.instance_system_health_supported != Some(false)
    }

    /// Apply SQL Server's discovered capability limits to a registered collection list.
    pub fn filter_collections<C>(&self, mut collections: Vec<C>, is_deadlock_history: impl Fn(&C) -> bool) -> Vec<C> {
        if !self.supports_deadlock_history() {
            collections.retain(|collection| !is_deadlock_history(collection));
        }
        collections
    }
}

pub struct HistoryTable {
    relation: &'static str,
    columns: fn() -> String,
    replica: Option<&'static str>,
    profile: &'static str,
}
impl HistoryTable {
    pub const fn database(columns: fn() -> String, profile: &'static str) -> Self {
        Self { relation: "sys.dm_db_resource_stats", columns, replica: Some("replica_role"), profile }
    }

    pub const fn pool(columns: fn() -> String) -> Self {
        Self { relation: "sys.dm_elastic_pool_resource_stats", columns, replica: None, profile: "" }
    }

    pub fn retained(&self) -> String {
        self.select("TOP (@P1) ", "", "ASC", self.profile)
    }
    pub fn latest(&self) -> String {
        // Admission needs the same utilization values, not a deployment interpretation. Keep its existing
        // native template unchanged; missing profile facts decode explicitly as Unknown.
        self.select("TOP (1) CONVERT(varchar(40),SYSUTCDATETIME(),126)+'Z' AS observed_at, ", "", "DESC", "")
    }
    pub fn windowed(&self) -> String {
        self.select(
            "TOP (@P1) ",
            r#"WHERE end_time >= CAST(CONVERT(datetimeoffset,@P2,127) AS datetime2)
 AND end_time < CAST(CONVERT(datetimeoffset,@P3,127) AS datetime2)
 AND (NULLIF(@P4,'') IS NULL OR end_time > CAST(CONVERT(datetimeoffset,NULLIF(@P4,''),127) AS datetime))"#,
            "ASC",
            self.profile,
        )
    }
    fn select(&self, prefix: &str, filter: &str, order: &str, profile: &str) -> String {
        format!(
            "SELECT /* culprit */ {prefix}CONVERT(varchar(40),CAST(end_time AS datetime2),126)+'Z' AS sample_at,{}{profile} FROM {} {filter} ORDER BY end_time {order} OPTION(MAXDOP 1)",
            (self.columns)(),
            self.relation
        )
    }
    pub fn inventory(&self) -> String {
        let replica = self.replica.map(|column| format!(", MAX({column}) AS replica_role")).unwrap_or_default();
        format!(
            r#"SELECT /* culprit */ CONVERT(varchar(40),SYSUTCDATETIME(),126)+'Z' AS observed_at,
 CONVERT(varchar(40),CAST(MIN(end_time) AS datetime2),126)+'Z' AS available_from,
 CONVERT(varchar(40),CAST(MAX(end_time) AS datetime2),126)+'Z' AS available_until,
 COUNT(CASE WHEN end_time >= CAST(CONVERT(datetimeoffset,@P1,127) AS datetime2)
             AND end_time < CAST(CONVERT(datetimeoffset,@P2,127) AS datetime2) THEN 1 END) AS selected_count,
 CONVERT(varchar(40),CAST(MIN(CASE WHEN end_time >= CAST(CONVERT(datetimeoffset,@P1,127) AS datetime2)
             AND end_time < CAST(CONVERT(datetimeoffset,@P2,127) AS datetime2) THEN end_time END) AS datetime2),126)+'Z' AS selected_first,
 CONVERT(varchar(40),CAST(MAX(CASE WHEN end_time >= CAST(CONVERT(datetimeoffset,@P1,127) AS datetime2)
             AND end_time < CAST(CONVERT(datetimeoffset,@P2,127) AS datetime2) THEN end_time END) AS datetime2),126)+'Z' AS selected_last,
 COUNT(*) AS retained_count{} FROM {} OPTION(MAXDOP 1)"#,
            replica, self.relation
        )
    }
}

/// Inventory counts say whether an exact retained window can be read, independently of any sample value.
pub fn retention_counts(row: &crate::row::NativeRow, maximum: u32) -> culprit_model::Result<(u32, i64)> {
    use crate::row::{integer, invalid_data};
    let selected = crate::row::code::<u32>(row, "selected_count")?;
    let retained = integer(row, "retained_count")?;
    if retained > i64::from(maximum) {
        return Err(culprit_protocol::CollectionStop::RowLimit.error());
    }
    if i64::from(selected) > retained {
        return Err(invalid_data());
    }
    Ok((selected, retained))
}

pub const COUNTER_COLUMNS: &str = "RTRIM(object_name) AS native_object, RTRIM(counter_name) AS native_name,\nRTRIM(instance_name) AS native_instance, cntr_value AS value, cntr_type AS native_type";

/// Same-row observer witness for native singleton/counter reads. Callers supply only fixed native clock SQL;
/// `i` is the existing sys.dm_os_sys_info singleton, never another source or connection.
pub enum InstancePointClock {
    CurrentUtc,
    PerformanceRead,
    ManagedInstanceRead,
}
pub fn instance_point_columns(clock: InstancePointClock) -> String {
    let clock = match clock {
        InstancePointClock::CurrentUtc => "SYSUTCDATETIME()",
        InstancePointClock::PerformanceRead => "@counter_observed_at",
        InstancePointClock::ManagedInstanceRead => "@observed_at",
    };
    format!(
        r#"i.sqlserver_start_time_ms_ticks AS started_at_ticks,i.ms_ticks,
 CAST(SERVERPROPERTY('EngineEdition') AS int) AS edition,
 CAST(SERVERPROPERTY('ProductMajorVersion') AS nvarchar(16)) AS major,
 CAST(SERVERPROPERTY('ServerName') AS nvarchar(128)) AS server_name,
 CAST(SERVERPROPERTY('MachineName') AS nvarchar(128)) AS machine_name,
 CAST(SERVERPROPERTY('ProcessID') AS int) AS process_id,
 CONVERT(varchar(40),{clock},127)+'Z' AS observed_at"#
    )
}

pub mod hyperscale_log_components;

pub mod native_fields;
pub mod schedulers;

pub mod scan_pressure;

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};

    fn discovered(system_health: Option<bool>) -> DiscoveredResource {
        DiscoveredResource {
            identity: SharedResourceIdentity {
                engine: crate::ID,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("ns"),
                native: NativeIdentity::new("inst"),
            },
            observed_at: "2026-01-01T00:00:00Z".into(),
            engine_edition: 3,
            instance_system_health_supported: system_health,
        }
    }

    #[test]
    fn discovered_resource_withdraws_deadlock_history_only_when_system_health_is_explicitly_unsupported() {
        assert!(discovered(Some(true)).supports_deadlock_history());
        assert!(discovered(None).supports_deadlock_history());
        assert!(!discovered(Some(false)).supports_deadlock_history());

        let registered = || vec!["waits", "deadlock_history", "resources"];
        assert_eq!(
            discovered(Some(true)).filter_collections(registered(), |&c| c == "deadlock_history"),
            vec!["waits", "deadlock_history", "resources"]
        );
        assert_eq!(
            discovered(None).filter_collections(registered(), |&c| c == "deadlock_history"),
            vec!["waits", "deadlock_history", "resources"]
        );
        assert_eq!(
            discovered(Some(false)).filter_collections(registered(), |&c| c == "deadlock_history"),
            vec!["waits", "resources"]
        );
    }
}
