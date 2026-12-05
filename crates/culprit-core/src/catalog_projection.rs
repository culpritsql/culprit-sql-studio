//! Shared pure projections from native catalog telemetry into `Snapshot` model types so live scans and archived
//! synthesis interpret the same schema, collation, operator-class, foreign-key, constraint, and sequence facts.

use crate::operations::SequenceCapacity;
use crate::telemetry::{MeasurementValue, NativeCatalogCounters, NativeCatalogDefinition, NativeCounterSet};
use crate::{ColumnInfo, ConstraintIssue};
use std::collections::BTreeMap;

/// Counter value as `f64` when present and parseable.
pub fn counter_number(set: &NativeCounterSet, key: &str) -> Option<f64> {
    match &set.counters.iter().find(|sample| sample.key == key)?.value {
        MeasurementValue::Integer(raw) => raw.parse::<f64>().ok(),
        MeasurementValue::Real(value) => Some(*value),
    }
}

/// Appends ` COLLATE <collation>` to MySQL/MariaDB `ColumnInfo::data_type` when the schema uses multiple column
/// collations and a column's collation differs from the dominant collation.
pub fn apply_mysql_mixed_collations(columns: &mut [ColumnInfo], collations: &[Option<&str>]) {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for coll in collations.iter().copied().flatten().filter(|s| !s.is_empty()) {
        *counts.entry(coll.to_ascii_lowercase()).or_default() += 1;
    }
    if counts.len() <= 1 {
        return;
    }
    let dominant = counts.iter().max_by_key(|(_, count)| *count).map(|(coll, _)| coll.as_str());
    for (col, coll) in columns.iter_mut().zip(collations.iter().copied()) {
        if let Some(coll) = coll.filter(|s| !s.is_empty())
            && dominant != Some(coll.to_ascii_lowercase().as_str())
        {
            col.data_type.push_str(&format!(" COLLATE {coll}"));
        }
    }
}

/// Canonicalizes MySQL/MariaDB `REFERENTIAL_CONSTRAINTS.DELETE_RULE`, mapping default `NO ACTION` to `None`.
pub fn mysql_delete_rule(raw: Option<&str>) -> Option<String> {
    match raw?.trim().to_ascii_uppercase().as_str() {
        "CASCADE" => Some("CASCADE".into()),
        "SET NULL" => Some("SET NULL".into()),
        "SET DEFAULT" => Some("SET DEFAULT".into()),
        "RESTRICT" => Some("RESTRICT".into()),
        _ => None,
    }
}

/// Formats one MySQL/MariaDB index key part from `information_schema.STATISTICS`, preserving prefix lengths, descending
/// sort order, and functional key parts without failing catalog projection when `COLUMN_NAME` is `NULL`.
pub fn mysql_index_key_part(
    column_name: Option<&str>,
    expression: Option<&str>,
    sub_part: Option<u64>,
    collation: Option<&str>,
    uncollected_fallback: &str,
) -> String {
    let base = match (column_name.filter(|s| !s.is_empty()), expression.filter(|s| !s.is_empty())) {
        (Some(col), _) => col.to_owned(),
        (None, Some(expr)) => format!("({expr})"),
        (None, None) => uncollected_fallback.to_owned(),
    };
    let base = match sub_part {
        Some(prefix) => format!("{base}({prefix})"),
        None => base,
    };
    if collation == Some("D") { format!("{base} DESC") } else { base }
}

/// Exact integer bounds `(min, max)` for MySQL/MariaDB `AUTO_INCREMENT` integer column types.
pub fn mysql_integer_bounds(column_type: &str) -> Option<(&'static str, &'static str)> {
    let ty = column_type.to_ascii_lowercase();
    let unsigned = ty.contains("unsigned");
    let base = ty.split(['(', ' ']).next()?;
    Some(match (base, unsigned) {
        ("tinyint", false) => ("-128", "127"),
        ("tinyint", true) => ("0", "255"),
        ("smallint", false) => ("-32768", "32767"),
        ("smallint", true) => ("0", "65535"),
        ("mediumint", false) => ("-8388608", "8388607"),
        ("mediumint", true) => ("0", "16777215"),
        ("int" | "integer", false) => ("-2147483648", "2147483647"),
        ("int" | "integer", true) => ("0", "4294967295"),
        ("bigint", false) => ("-9223372036854775808", "9223372036854775807"),
        ("bigint", true) => ("0", "18446744073709551615"),
        _ => return None,
    })
}

/// Projects a MySQL/MariaDB `AUTO_INCREMENT` observation into a `SequenceCapacity`.
pub fn mysql_sequence_capacity(
    name: String,
    table: Option<String>,
    column_type: &str,
    current: String,
    increment: String,
) -> Option<SequenceCapacity> {
    let (minimum, maximum) = mysql_integer_bounds(column_type)?;
    Some(SequenceCapacity {
        name,
        table,
        current,
        increment,
        minimum: minimum.into(),
        maximum: maximum.into(),
        cycles: false,
        allocated: true,
    })
}

/// Appends `issue` to `issues` without duplicating `(schema, table, name, kind)` when both `ForeignKeys` and
/// `CheckConstraints` (`UnvalidatedConstraints`) report the same `NOT VALID` foreign key.
pub fn push_unique_constraint_issue(issues: &mut Vec<ConstraintIssue>, issue: ConstraintIssue) {
    if let Some(existing) = issues.iter_mut().find(|existing| {
        existing.schema == issue.schema
            && existing.table == issue.table
            && existing.name == issue.name
            && existing.kind == issue.kind
    }) {
        existing.inheritance_child |= issue.inheritance_child;
        existing.disabled |= issue.disabled;
    } else {
        issues.push(issue);
    }
}

/// Projects a PostgreSQL `NativeCatalogCounters` (`sequence`) into `SequenceCapacity`.
pub fn pg_sequence_capacity(reading: &NativeCatalogCounters) -> Option<SequenceCapacity> {
    let values = &reading.catalog.properties;
    Some(SequenceCapacity {
        name: values.get("name")?.clone(),
        table: values.get("table_name").cloned(),
        current: values.get("current_value")?.clone(),
        increment: values.get("step")?.clone(),
        minimum: values.get("min_value")?.clone(),
        maximum: values.get("max_value")?.clone(),
        cycles: values.get("cycle").is_some_and(|value| value == "t" || value == "true"),
        allocated: true,
    })
}

/// Binds the receipt's saved catalog properties to the shared native index decoder.
pub fn pg_archive_opclasses(def: &NativeCatalogDefinition, key_count: usize) -> Option<Vec<String>> {
    culprit_postgres_family_knowledge::catalog::archived_index_opclasses(&def.properties, key_count)
}
