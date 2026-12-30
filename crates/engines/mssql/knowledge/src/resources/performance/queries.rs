//! Fixed native counter queries for each acquisition population.
use super::{PROFILE, PerformanceCounterInstances, PerformanceCounterSpec};
use crate::resources::COUNTER_COLUMNS;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy)]
pub enum CounterRead {
    Shared,
    Instance,
    Pool,
}

pub fn counter_query(read: CounterRead) -> String {
    match read {
        CounterRead::Shared => query("", &shared_relation(), "", "", "MAXDOP 1"),
        CounterRead::Instance => governed_query(""),
        CounterRead::Pool => {
            governed_query(",CONVERT(nvarchar(60),DATABASEPROPERTYEX(DB_NAME(),N'Updateability')) AS updateability")
        }
    }
}

/// The server looks up the group and the pool of each counter by name. To hash or sort them for that would take query
/// memory, for which this read would have to wait while memory is short. So both lists go into small tables with a key.
fn governed_query(native_context: &str) -> String {
    let hints = "FORCE ORDER,LOOP JOIN,MAXDOP 1";
    let counters = query("TOP (@P1) ", &governed_relation(), &governor_columns(), native_context, hints);
    format!("{GOVERNOR_NAMES}{counters}")
}

fn query(top: &str, relation: &str, extra: &str, native_context: &str, hints: &str) -> String {
    format!(
        "DECLARE @counter_observed_at datetime2(7)=SYSUTCDATETIME();
/* culprit */ SELECT {top}{COUNTER_COLUMNS},
CONVERT(nvarchar(40),@counter_observed_at,127)+N'Z' AS counter_observed_at,
CONVERT(int,SERVERPROPERTY(N'EngineEdition')) AS engine_edition,
CONVERT(nvarchar(128),DATABASEPROPERTYEX(DB_NAME(),N'Edition')) AS database_edition,
CONVERT(nvarchar(128),DATABASEPROPERTYEX(DB_NAME(),N'ReplicaID')) AS replica_id{native_context}{extra}
{relation} OPTION({hints})"
    )
}

const GOVERNOR_NAMES: &str = r#"DECLARE /* culprit */ @every bigint=9223372036854775807;
DECLARE @groups TABLE(place int IDENTITY,name_key varbinary(256) NOT NULL,group_id int NOT NULL,pool_id int NULL,
 name nvarchar(128) NULL,statistics_start_time datetime NULL,PRIMARY KEY(name_key,group_id));
DECLARE @pools TABLE(place int IDENTITY,name_key varbinary(256) NOT NULL,pool_id int NOT NULL,
 name nvarchar(128) NULL,statistics_start_time datetime NULL,PRIMARY KEY(name_key,pool_id));
INSERT @groups SELECT TOP (@every) CONVERT(varbinary(256),name),group_id,pool_id,name,statistics_start_time
 FROM sys.dm_resource_governor_workload_groups OPTION(MAXDOP 1,OPTIMIZE FOR(@every=1));
INSERT @pools SELECT TOP (@every) CONVERT(varbinary(256),name),pool_id,name,statistics_start_time
 FROM sys.dm_resource_governor_resource_pools OPTION(MAXDOP 1,OPTIMIZE FOR(@every=1));
DECLARE @left_out int=(SELECT COUNT(*) FROM @groups WHERE place>@P2)+(SELECT COUNT(*) FROM @pools WHERE place>@P2);
"#;

const GOVERNOR_JOINS: &str = r#"LEFT JOIN @groups AS w
  ON RIGHT(RTRIM(c.object_name),LEN(N':Workload Group Stats'))=N':Workload Group Stats'
   AND CONVERT(varbinary(256),RTRIM(c.instance_name))=w.name_key
 LEFT JOIN @pools AS p
  ON RIGHT(RTRIM(c.object_name),LEN(N':Resource Pool Stats'))=N':Resource Pool Stats'
   AND CONVERT(varbinary(256),RTRIM(c.instance_name))=p.name_key"#;

fn governor_columns() -> String {
    format!(
        r#",
 {},@left_out AS rg_left_out,w.group_id AS rg_group_id,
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

/// Compares two texts byte by byte. By the rules of the server's language each comparison costs many times as much.
const BY_BYTES: &str = " COLLATE Latin1_General_100_BIN2";

fn shared_relation() -> String {
    format!("FROM sys.dm_os_performance_counters WHERE {}", selection(PROFILE.fields.iter().map(|spec| (spec, false))))
}

/// The server's own row comes first, so it is read once and not again for every counter. A group or a pool without a place
/// among `@P2` has no row here, and `rg_left_out` counts those. One that the server doesn't list keeps its row.
fn governed_relation() -> String {
    let profile = &PROFILE;
    let selected = profile
        .fields
        .iter()
        .chain(profile.common_fields)
        .chain(profile.investigation_fields)
        .map(|spec| (spec, false))
        .chain(profile.detailed_fields.iter().map(|spec| (spec, true)));
    format!(
        "FROM sys.dm_os_sys_info AS i CROSS JOIN (SELECT object_name,counter_name,instance_name,cntr_value,cntr_type
 FROM sys.dm_os_performance_counters WHERE {}) AS c
 {GOVERNOR_JOINS}
 WHERE COALESCE(w.place,p.place,0)<=@P2",
        selection(selected)
    )
}

/// Which rows the server brings. It has some 60 for each of its databases, so each row is first asked for its name alone,
/// and only one with a wanted name for its instance and its object. `CASE` fixes this order, and `AND` promises none.
///
/// The texts come only from the fixed specifications, never from a database value or user input.
fn selection<'a>(specs: impl Iterator<Item = (&'a PerformanceCounterSpec, bool)>) -> String {
    let mut rules = BTreeMap::<_, BTreeSet<String>>::new();
    for (spec, exact_object) in specs {
        rules.entry(spec.native_name).or_default().insert(rule(spec, exact_object));
    }
    let mut names = BTreeMap::<_, Vec<String>>::new();
    for (name, rules) in rules {
        names.entry(rules).or_default().push(format!("N'{name}'"));
    }
    let cases = names.into_iter().map(|(rules, names)| {
        let rules = rules.into_iter().collect::<Vec<_>>().join(" OR ");
        format!("\n  WHEN counter_name{BY_BYTES} IN ({}) THEN CASE WHEN {rules} THEN 1 END", names.join(","))
    });
    format!("CASE{} END=1", cases.collect::<String>())
}

fn rule(spec: &PerformanceCounterSpec, exact_object: bool) -> String {
    let instance = match spec.instances {
        PerformanceCounterInstances::Uninstanced => Some(format!("RTRIM(instance_name){BY_BYTES}=N''")),
        PerformanceCounterInstances::Named(names) => {
            let names = names.iter().map(|name| format!("N'{name}'")).collect::<Vec<_>>().join(",");
            Some(format!("RTRIM(instance_name){BY_BYTES} IN ({names})"))
        }
        PerformanceCounterInstances::Any => None,
    };
    let object = spec.object_family.map(|family| {
        let pattern = if exact_object { format!("%:{family}") } else { format!("%{family}%") };
        format!("RTRIM(object_name){BY_BYTES} LIKE N'{pattern}'")
    });
    let rules = instance.into_iter().chain(object).collect::<Vec<_>>().join(" AND ");
    if rules.is_empty() { "1=1".into() } else { format!("({rules})") }
}

/// What a statement asks of a row with this name, besides the name.
#[cfg(test)]
pub(crate) fn rule_of<'a>(sql: &'a str, name: &str) -> &'a str {
    let name = format!("N'{name}'");
    let mut branches = sql.split("\n  WHEN counter_name").skip(1).filter_map(|branch| {
        let (names, rule) = branch.split_once(") THEN CASE WHEN ")?;
        let names = names.split_once(" IN (")?.1;
        names.split(',').any(|one| one == name).then(|| rule.split_once(" THEN 1 END").map(|(rule, _)| rule))?
    });
    let rule = branches.next().unwrap_or_else(|| panic!("nobody asks for {name}"));
    assert!(branches.next().is_none(), "{name} stands twice");
    rule
}
