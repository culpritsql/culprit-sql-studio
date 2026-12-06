//! Fixed native counter queries for each acquisition population.
use super::{PROFILE, PerformanceCounterInstances, PerformanceCounterSpec};
use crate::resources::COUNTER_COLUMNS;

#[derive(Clone, Copy)]
pub enum CounterRead {
    Shared,
    Instance,
    Pool,
}

pub fn counter_query(read: CounterRead) -> String {
    match read {
        CounterRead::Shared => query(&shared_relation(), "", ""),
        CounterRead::Instance => query(&governed_relation(), &governor_columns(), ""),
        CounterRead::Pool => query(
            &governed_relation(),
            &governor_columns(),
            ",CONVERT(nvarchar(60),DATABASEPROPERTYEX(DB_NAME(),N'Updateability')) AS updateability",
        ),
    }
}

fn query(relation: &str, extra: &str, native_context: &str) -> String {
    format!(
        "DECLARE @counter_observed_at datetime2(7)=SYSUTCDATETIME();
/* culprit */ SELECT {COUNTER_COLUMNS},
CONVERT(nvarchar(40),@counter_observed_at,127)+N'Z' AS counter_observed_at,
CONVERT(int,SERVERPROPERTY(N'EngineEdition')) AS engine_edition,
CONVERT(nvarchar(128),DATABASEPROPERTYEX(DB_NAME(),N'Edition')) AS database_edition,
CONVERT(nvarchar(128),DATABASEPROPERTYEX(DB_NAME(),N'ReplicaID')) AS replica_id{native_context}{extra}
{relation} OPTION(MAXDOP 1)"
    )
}

const GOVERNOR_RELATION: &str = r#"FROM sys.dm_os_performance_counters AS c
 CROSS JOIN sys.dm_os_sys_info AS i
 LEFT JOIN sys.dm_resource_governor_workload_groups AS w
  ON RIGHT(RTRIM(c.object_name),LEN(N':Workload Group Stats'))=N':Workload Group Stats'
   AND CONVERT(varbinary(256),RTRIM(c.instance_name))=CONVERT(varbinary(256),w.name)
 LEFT JOIN sys.dm_resource_governor_resource_pools AS p
  ON RIGHT(RTRIM(c.object_name),LEN(N':Resource Pool Stats'))=N':Resource Pool Stats'
   AND CONVERT(varbinary(256),RTRIM(c.instance_name))=CONVERT(varbinary(256),p.name)"#;

fn governor_columns() -> String {
    format!(
        r#",
 {},w.group_id AS rg_group_id,
 CASE WHEN RIGHT(RTRIM(c.object_name),LEN(N':Workload Group Stats'))=N':Workload Group Stats'
  THEN w.pool_id ELSE p.pool_id END AS rg_pool_id,
 CASE WHEN RIGHT(RTRIM(c.object_name),LEN(N':Workload Group Stats'))=N':Workload Group Stats'
  THEN w.name ELSE p.name END AS rg_name,
 CASE WHEN RIGHT(RTRIM(c.object_name),LEN(N':Workload Group Stats'))=N':Workload Group Stats'
  THEN CONVERT(varchar(40),CAST(w.statistics_start_time AS datetime2),126)
  ELSE CONVERT(varchar(40),CAST(p.statistics_start_time AS datetime2),126) END AS rg_statistics_started_without_offset"#,
        crate::resources::instance_point_columns(crate::resources::InstancePointClock::PerformanceRead)
    )
}

// Match the native counter name once per profile entry. The family and instance rules qualify that match.
fn shared_relation() -> String {
    let mut groups = Vec::new();
    let mut rows = Vec::new();
    for spec in PROFILE.fields {
        let rule = (spec.object_family, instance_condition(spec.instances));
        let group = groups.iter().position(|existing| existing == &rule).unwrap_or_else(|| {
            groups.push(rule);
            groups.len() - 1
        });
        let pattern = spec
            .object_family
            .map_or_else(|| "CONVERT(nvarchar(64),NULL)".to_owned(), |family| format!("N'%{family}%'"));
        rows.push(format!("(N'{}',{pattern},{group})", spec.native_name));
    }
    let instances = groups
        .iter()
        .enumerate()
        .map(|(group, (_, condition))| format!("(sel.instance_group={group}{condition})"))
        .collect::<Vec<_>>()
        .join(" OR ");
    format!(
        "FROM sys.dm_os_performance_counters INNER JOIN (VALUES {}) sel(wanted,pattern,instance_group) ON counter_name=sel.wanted WHERE (sel.pattern IS NULL OR object_name LIKE sel.pattern) AND ({instances})",
        rows.join(",")
    )
}

fn governed_relation() -> String {
    // The selector grammar comes only from these fixed specifications, never from a database value or user input.
    let profile = &PROFILE;
    let selected = profile
        .fields
        .iter()
        .chain(profile.common_fields)
        .chain(profile.investigation_fields)
        .map(|spec| (spec, false))
        .chain(profile.detailed_fields.iter().map(|spec| (spec, true)));
    let filter =
        selected.map(|(spec, exact_object)| counter_predicate(spec, exact_object)).collect::<Vec<_>>().join(" OR ");
    format!("{GOVERNOR_RELATION} WHERE {filter}")
}

fn counter_predicate(spec: &PerformanceCounterSpec, exact_object: bool) -> String {
    let family = spec
        .object_family
        .map(|family| {
            if exact_object {
                format!("RIGHT(RTRIM(object_name),LEN(N':{family}'))=N':{family}' AND ")
            } else {
                format!("object_name LIKE N'%{family}%' AND ")
            }
        })
        .unwrap_or_default();
    let instance = instance_condition(spec.instances);
    format!("({family}counter_name=N'{}'{instance})", spec.native_name)
}

fn instance_condition(instances: PerformanceCounterInstances) -> String {
    match instances {
        PerformanceCounterInstances::Uninstanced => " AND RTRIM(instance_name)=N''".into(),
        PerformanceCounterInstances::Named(names) => format!(
            " AND RTRIM(instance_name) IN ({})",
            names.iter().map(|name| format!("N'{name}'")).collect::<Vec<_>>().join(",")
        ),
        PerformanceCounterInstances::Any => String::new(),
    }
}
