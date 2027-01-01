//! Allocations in PostgreSQL's main shared-memory segment (13+), not private backend or dynamic shared memory.
//! The native name/offset tuple is namespaced by the observed postmaster epoch; it is not a host or query owner.
//! Anonymous and free allocations retain their native NULLs rather than acquiring guessed component names.
//! Only a superuser may read them, and `pg_read_all_stats` since 15. An answer without them names the missing right.
//! https://www.postgresql.org/docs/current/view-pg-shmem-allocations.html
use crate::{
    family::rights::ALL_STATS,
    row_helpers::{flag_strict, invalid, text},
};
use culprit_model::{
    Error, ErrorCode, MeasurementScope, NativeIdentity, Result,
    error::{DeclaredRight, SourceRefusal},
    measurement::CounterUnit,
    native_counters::{NativeCounterSample, NativeCounterSet},
    plan::digest,
    time::canonical_time,
};
use culprit_protocol::{CollectionStop, NativeRow};
use std::collections::{BTreeMap, BTreeSet};

pub const SOURCE_NAME: &str = crate::scan::SHARED_MEMORY_ALLOCATIONS;
pub(crate) const NATIVE_OBJECT: &str = "pg_catalog.pg_shmem_allocations";
pub(crate) const MIN_VERSION: u32 = 130_000;
pub const MAX_ALLOCATIONS: usize = 4096;
const NAME_COLUMN: &str = "name";
const OFFSET_COLUMN: &str = "off";
pub const FIELDS: &[&str] = &["size", "allocated_size"];

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Available,
    Restricted,
    Unsupported,
}

pub fn supported(version: u32) -> bool {
    version >= MIN_VERSION
}

/// What a login needs that isn't a superuser. Before 15 the server gives both to nobody, `pg_read_all_stats` included, and
/// whoever may use a view still needs the right to call its function.
/// https://github.com/postgres/postgres/blob/REL_14_STABLE/src/backend/catalog/system_views.sql
pub fn rights(version: u32) -> &'static [DeclaredRight] {
    const BOTH: &str =
        "SELECT ON pg_catalog.pg_shmem_allocations + EXECUTE ON FUNCTION pg_catalog.pg_get_shmem_allocations()";
    const BEFORE_15: &[DeclaredRight] = &[DeclaredRight::everywhere(BOTH)];
    if version < 150_000 { BEFORE_15 } else { ALL_STATS }
}

pub fn access_sql() -> String {
    format!(
        "SELECT pg_catalog.has_table_privilege(current_user,'{NATIVE_OBJECT}','SELECT')
        AND pg_catalog.has_function_privilege(current_user,'pg_catalog.pg_get_shmem_allocations()','EXECUTE') AS can_read"
    )
}

pub fn decode_access(row: &impl NativeRow) -> Result<Access> {
    Ok(if flag_strict(row, "can_read")? { Access::Available } else { Access::Restricted })
}

pub fn permission_error(version: u32) -> Error {
    SourceRefusal::missing_right(rights(version)).into_error()
}

/// One native projection serves the independent snapshot read and the InstanceOperational UNION.
pub fn branch_sql() -> String {
    let fields = FIELDS.iter().map(|column| format!("'{column}',m.{column}::text")).collect::<Vec<_>>().join(",");
    format!(
        "SELECT '{SOURCE_NAME}'::text AS native_source,
        pg_catalog.jsonb_build_object('{NAME_COLUMN}',m.{NAME_COLUMN},'{OFFSET_COLUMN}',m.{OFFSET_COLUMN}::text,{fields})::text AS native_values
        FROM {NATIVE_OBJECT} m"
    )
}

pub fn query(limit: usize) -> String {
    format!("SELECT * FROM ({}) native_memory LIMIT {limit}", branch_sql())
}

pub fn prepare_read(version: u32, started_at: &str, limit: usize) -> Result<(String, usize, String)> {
    if !supported(version) {
        return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
    }
    let started_at = canonical_time(started_at)?;
    let limit = limit.min(MAX_ALLOCATIONS);
    if limit == 0 {
        return Err(CollectionStop::RowLimit.error());
    }
    Ok((started_at, limit, query(limit + 1)))
}

pub fn decode_rows(rows: &[impl NativeRow], started_at: &str, limit: usize) -> Result<Vec<NativeCounterSet>> {
    if rows.len() > limit {
        return Err(CollectionStop::RowLimit.error());
    }
    if rows.is_empty() {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    let mut seen = BTreeSet::new();
    rows.iter()
        .map(|row| {
            let sample = decode_values(&text(row, "native_values")?, started_at)?;
            if !seen.insert(sample.identity.clone()) {
                return Err(invalid());
            }
            Ok(sample)
        })
        .collect()
}

/// The properties that `decode_values` writes beside the counters.
pub fn known_counter_property(name: &str) -> bool {
    [NAME_COLUMN, OFFSET_COLUMN].contains(&name)
}

pub fn decode_values(values: &str, started_at: &str) -> Result<NativeCounterSet> {
    let values: serde_json::Value = serde_json::from_str(values).map_err(|_| invalid())?;
    let values = values.as_object().ok_or_else(invalid)?;
    let started_at = canonical_time(started_at)?;
    let name = optional(values, NAME_COLUMN)?;
    let offset = scalar(values, OFFSET_COLUMN)?;
    let tuple = serde_json::to_vec(&(&name, offset)).map_err(|_| invalid())?;
    let identity = NativeIdentity::new(digest(&tuple))
        .qualified("native_object", NATIVE_OBJECT)
        .qualified("postmaster_started_at", started_at);
    let mut properties = BTreeMap::new();
    if let Some(name) = name {
        properties.insert(NAME_COLUMN.into(), name);
    }
    if let Some(offset) = offset {
        properties.insert(OFFSET_COLUMN.into(), offset.to_string());
    }
    let counters = FIELDS
        .iter()
        .filter_map(|column| match scalar(values, column) {
            Ok(Some(value)) => Some(Ok(NativeCounterSample::gauge(
                column,
                value,
                CounterUnit::Bytes,
                MeasurementScope::Server,
                NATIVE_OBJECT,
                column,
            ))),
            Ok(None) => None,
            Err(error) => Some(Err(error)),
        })
        .collect::<Result<Vec<_>>>()?;
    let sample = NativeCounterSet {
        ratios: Vec::new(),
        ratio_gaps: Vec::new(),
        identity,
        scope: MeasurementScope::Server,
        counters,
        properties,
    };
    if !sample.is_valid() {
        return Err(invalid());
    }
    Ok(sample)
}

fn optional(values: &serde_json::Map<String, serde_json::Value>, column: &str) -> Result<Option<String>> {
    match values.get(column) {
        Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(value)) => Ok(Some(value.clone())),
        _ => Err(invalid()),
    }
}

fn scalar(values: &serde_json::Map<String, serde_json::Value>, column: &str) -> Result<Option<u64>> {
    optional(values, column)?.map(|value| value.parse::<u64>().map_err(|_| invalid())).transpose()
}
