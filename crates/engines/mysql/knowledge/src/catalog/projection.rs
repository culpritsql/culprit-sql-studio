//! Interpret native catalog columns the same way for live and retained data.

use culprit_model::catalog::ColumnInfo;
use std::collections::BTreeMap;

/// Appends ` COLLATE <collation>` to MySQL/MariaDB `ColumnInfo::data_type` when the schema uses multiple column
/// collations and a column's collation differs from the dominant collation.
pub fn apply_mixed_collations(columns: &mut [ColumnInfo], collations: &[Option<&str>]) {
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
pub fn delete_rule(raw: Option<&str>) -> Option<String> {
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
pub fn index_key_part(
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_projection_preserves_native_index_parts_and_explicit_delete_actions() {
        assert_eq!(delete_rule(Some(" restrict ")).as_deref(), Some("RESTRICT"));
        assert_eq!(delete_rule(Some("NO ACTION")), None);
        assert_eq!(delete_rule(None), None);
        assert_eq!(index_key_part(Some("amount"), Some("ignored"), Some(8), Some("D"), "withheld"), "amount(8) DESC");
        assert_eq!(index_key_part(None, Some("abs(amount)"), None, None, "withheld"), "(abs(amount))");
        assert_eq!(index_key_part(None, None, None, None, "withheld"), "withheld");
    }

    #[test]
    fn only_a_non_dominant_known_collation_changes_the_column_type() {
        let column = ColumnInfo {
            schema: "app".into(),
            table: "example".into(),
            name: "value".into(),
            data_type: "varchar(20)".into(),
            nullable: false,
            default: None,
            generated: false,
            ordinal: 1,
        };
        let mut columns = vec![column; 4];
        apply_mixed_collations(
            &mut columns,
            &[Some("utf8mb4_bin"), Some("UTF8MB4_BIN"), Some("utf8mb4_general_ci"), None],
        );
        assert_eq!(
            columns.iter().map(|column| column.data_type.as_str()).collect::<Vec<_>>(),
            ["varchar(20)", "varchar(20)", "varchar(20) COLLATE utf8mb4_general_ci", "varchar(20)"]
        );
    }
}
