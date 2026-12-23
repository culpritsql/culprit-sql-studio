//! One native field table drives optional-column selection, SQL projection, decoding and NULL metadata.
use super::*;
use crate::row::optional_counter;

const OBJECT: &str = "sys.dm_exec_query_memory_grants";
struct Field {
    name: &'static str,
    optional: bool,
    assign: fn(&mut NativeExecutionGrant, Option<String>),
}
const FIELDS: &[Field] = &[
    Field { name: "requested_memory_kb", optional: false, assign: |row, value| row.requested_kibibytes = value },
    Field { name: "required_memory_kb", optional: false, assign: |row, value| row.required_kibibytes = value },
    Field { name: "granted_memory_kb", optional: false, assign: |row, value| row.granted_kibibytes = value },
    Field { name: "used_memory_kb", optional: false, assign: |row, value| row.used_kibibytes = value },
    Field { name: "max_used_memory_kb", optional: false, assign: |row, value| row.maximum_used_kibibytes = value },
    Field { name: "ideal_memory_kb", optional: false, assign: |row, value| row.ideal_kibibytes = value },
    Field { name: "wait_time_ms", optional: false, assign: |row, value| row.wait_ms = value },
    Field { name: "timeout_sec", optional: false, assign: |row, value| row.timeout_seconds = value },
    Field { name: "dop", optional: false, assign: |row, value| row.degree_of_parallelism = value },
    Field { name: "reserved_worker_count", optional: true, assign: |row, value| row.reserved_workers = value },
    Field { name: "used_worker_count", optional: true, assign: |row, value| row.used_workers = value },
    Field { name: "max_used_worker_count", optional: true, assign: |row, value| row.maximum_used_workers = value },
];
struct Property {
    name: &'static str,
    read: fn(&NativeRow, &str) -> Result<Option<String>>,
    assign: fn(&mut NativeExecutionGrant, String),
}
const PROPERTIES: &[Property] = &[
    Property {
        name: "queue_id",
        read: |row, name| optional_counter(row, name),
        assign: |row, value| row.queue.identity = Some(NativeIdentity::new(value)),
    },
    Property {
        name: "wait_order",
        read: |row, name| optional_counter(row, name),
        assign: |row, value| row.queue.position = Some(value),
    },
    Property {
        name: "is_next_candidate",
        read: read_boolean,
        assign: |row, value| row.queue.next_candidate = Some(value == "1"),
    },
    Property { name: "is_small", read: read_boolean, assign: |row, value| row.queue.small = Some(value == "1") },
    Property {
        name: "query_cost",
        read: read_cost,
        assign: |row, value| {
            row.native_properties.insert("query_cost".into(), value);
        },
    },
];
fn names() -> impl Iterator<Item = &'static str> {
    FIELDS.iter().map(|field| field.name).chain(PROPERTIES.iter().map(|field| field.name))
}
fn read_boolean(row: &NativeRow, name: &str) -> Result<Option<String>> {
    Ok(crate::row::optional_boolean(row, name)?.map(|value| u8::from(value).to_string()))
}
fn read_cost(row: &NativeRow, name: &str) -> Result<Option<String>> {
    Ok(crate::row::optional_nonnegative_number(row, name)?.map(|value| value.to_string()))
}

pub struct Layout {
    available: BTreeSet<String>,
    resource: resource::Layout,
    workload_group: workload_group::Layout,
}
pub use crate::activity::inventory_columns;

pub fn inventory_sql(shared_scope: bool, workload_group_scope: bool) -> String {
    let mut probes = vec![inventory_columns(OBJECT, "", names())];
    if shared_scope {
        probes.push(resource::inventory_sql());
    }
    if workload_group_scope {
        probes.push(workload_group::inventory_sql());
    }
    format!("{} {}", probes.join(" UNION ALL "), super::super::sql::QueryPolicy::MemoryDiagnostic.hints())
}
impl Layout {
    pub async fn read<R: SqlServerSession>(reader: &mut R, owner: &crate::local_source::Context) -> Result<Self> {
        let shared_scope = resource::qualified_scope(owner);
        let workload_group_scope = workload_group::qualified_scope(owner, shared_scope);
        let rows = reader
            .query(
                &inventory_sql(shared_scope, workload_group_scope),
                vec![],
                FIELDS.len() + PROPERTIES.len() + resource::COLUMN_COUNT + workload_group::COLUMN_COUNT + 1,
            )
            .await
            .map_err(ReadError::into_error)?;
        let mut available = BTreeSet::new();
        for row in &rows {
            let name = crate::row::text(row, "name")?;
            if !(self::names().any(|field| field == name)
                || resource::is_inventory_name(&name)
                || workload_group::is_inventory_name(&name))
                || !available.insert(name)
            {
                return Err(invalid_data());
            }
        }
        if FIELDS.iter().any(|field| !field.optional && !available.contains(field.name))
            || PROPERTIES.iter().any(|field| !available.contains(field.name))
        {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        Ok(Self::from_inventory(available, shared_scope, workload_group_scope))
    }

    fn from_inventory(available: BTreeSet<String>, shared_scope: bool, workload_group_scope: bool) -> Self {
        Self {
            resource: resource::Layout::from_inventory(&available, shared_scope),
            workload_group: workload_group::Layout::from_inventory(&available, workload_group_scope),
            available,
        }
    }

    #[cfg(feature = "native-reads")]
    /// A database reports only the columns of its grants. An instance adds its semaphores and, from SQL Server 2025,
    /// its workload groups and their limits. The oldest ones don't count the workers of a grant.
    pub(crate) fn declared_layouts() -> [Self; 6] {
        let columns = |worker_counts: bool| {
            let fields = FIELDS.iter().filter(move |field| worker_counts || !field.optional).map(|field| field.name);
            fields.chain(PROPERTIES.iter().map(|property| property.name)).map(str::to_owned).collect()
        };
        let adding = |columns: &BTreeSet<String>, views: &[String]| columns.iter().chain(views).cloned().collect();
        let semaphores: Vec<_> = resource::names().map(resource::inventory_name).collect();
        let groups: Vec<_> = workload_group::names().map(workload_group::inventory_name).collect();
        let limits: Vec<_> = workload_group::limit_names().map(workload_group::limit_inventory_name).collect();
        let database = columns(true);
        let instance = adding(&database, &semaphores);
        let grouped = adding(&instance, &groups);
        let limited = adding(&grouped, &limits);
        let oldest = columns(false);
        let oldest_instance = adding(&oldest, &semaphores);
        [database, instance, grouped, limited, oldest, oldest_instance]
            .map(|columns| Self::from_inventory(columns, true, true))
    }
    pub fn projection(&self) -> String {
        let counters = names()
            .map(|name| {
                let expression =
                    if self.available.contains(name) { format!("mg.[{name}]") } else { "CAST(NULL AS bigint)".into() };
                format!("{expression} AS grant_{name}")
            })
            .collect::<Vec<_>>()
            .join(",");
        format!("{counters},{},{}", self.resource.projection(), self.workload_group.projection())
    }
    pub fn resource_join(&self) -> String {
        format!("{} {}", self.resource.join(), self.workload_group.joins())
    }
    pub fn decode(&self, row: &NativeRow, grant: &mut NativeExecutionGrant) -> Result<()> {
        for field in FIELDS {
            if !self.available.contains(field.name) {
                continue;
            }
            grant.available_columns.push(field.name.into());
            let value = optional_counter(row, &format!("grant_{}", field.name))?;
            if value.is_none() {
                grant.native_null_columns.push(field.name.into());
            }
            (field.assign)(grant, value);
        }
        for field in PROPERTIES {
            grant.available_columns.push(field.name.into());
            match (field.read)(row, &format!("grant_{}", field.name))? {
                Some(value) => (field.assign)(grant, value),
                None => grant.native_null_columns.push(field.name.into()),
            }
        }
        for (name, alias) in [
            ("grant_time", "grant_granted_without_offset"),
            ("sql_handle", "grant_sql_handle"),
            ("plan_handle", "grant_plan_handle"),
            ("pool_id", "grant_pool_id"),
            ("group_id", "grant_group_id"),
            ("resource_semaphore_id", "grant_semaphore_id"),
        ] {
            grant.available_columns.push(name.into());
            if matches!(super::super::rows::value(row, alias)?, crate::row::Val::Null) {
                grant.native_null_columns.push(name.into());
            }
        }
        self.resource.decode(row, grant)?;
        self.workload_group.decode(row, grant)
    }
}

pub fn record_column(grant: &mut NativeExecutionGrant, name: String, null: bool) {
    grant.available_columns.push(name.clone());
    if null {
        grant.native_null_columns.push(name);
    }
}
#[cfg(feature = "native-test-support")]
pub fn columns() -> Vec<NativeRow> {
    names()
        .map(|name| NativeRow::of(&[("name", crate::row::Val::Text(name.into()))]))
        .chain(resource::columns())
        .collect()
}

#[cfg(feature = "native-test-support")]
pub fn observed_layout(columns: &[String]) -> Layout {
    let available = names()
        .map(str::to_owned)
        .filter(|name| columns.contains(name))
        .chain(
            columns
                .iter()
                .filter(|name| resource::is_inventory_name(name) || workload_group::is_inventory_name(name))
                .cloned(),
        )
        .collect();
    Layout::from_inventory(available, true, true)
}
