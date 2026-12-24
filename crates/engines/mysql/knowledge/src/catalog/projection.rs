//! Interpret native catalog columns the same way for live and retained data.

use crate::reads::Flavor;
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

/// The default of a column as SQL. MariaDB reports it that way since 10.2.7. MySQL and an older MariaDB report a text
/// without its quotes, where `Pending approval` looks like two names.
pub fn default_sql(value: String, data_type: &str, extra: Option<&str>, flavor: Flavor, version: &str) -> String {
    if flavor == Flavor::Mariadb && culprit_model::version_at_least(version, [10, 2, 7]) {
        return value;
    }
    let expression = extra.is_some_and(|extra| extra.to_ascii_uppercase().contains("DEFAULT_GENERATED"));
    let data_type = data_type.trim().to_ascii_lowercase();
    let is_a = |types: &[&str]| types.iter().any(|name| data_type.starts_with(name));
    let number =
        is_a(&["tinyint", "smallint", "mediumint", "int", "bigint", "dec", "numeric", "float", "double", "year"]);
    // `b'0'`, and the hexadecimal digits that a newer server reports for bytes.
    let bits = is_a(&["bit"]) || is_a(&["binary", "varbinary"]) && value.starts_with("0x");
    // MySQL 5.7 doesn't mark the only expression that it knows.
    let clock = is_a(&["timestamp", "datetime"]) && value.to_ascii_uppercase().starts_with("CURRENT_TIMESTAMP");
    if expression || number || bits || clock {
        return value;
    }
    culprit_mysql_portable::quote_string_literal(&value).unwrap_or_else(|_| {
        let digits: String = value.bytes().map(|byte| format!("{byte:02x}")).collect();
        format!("0x{digits}")
    })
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
    fn a_text_default_is_quoted_and_an_expression_or_a_number_is_not() {
        let mysql = |value: &str, data_type, extra| default_sql(value.into(), data_type, extra, Flavor::Mysql, "8.4.3");
        for (value, data_type, extra, shown) in [
            ("Pending approval", "varchar(40)", None, "'Pending approval'"),
            ("O'Hara\\", "varchar(40)", Some(""), "'O''Hara\\\\'"),
            ("", "char(1)", None, "''"),
            ("42", "varchar(8)", None, "'42'"),
            ("current_timestamp", "varchar(40)", None, "'current_timestamp'"),
            ("open", "enum('open','closed')", None, "'open'"),
            ("2020-01-01 00:00:00", "datetime", None, "'2020-01-01 00:00:00'"),
            ("42", "int unsigned", None, "42"),
            ("0.00", "decimal(10,2)", None, "0.00"),
            ("b'0'", "bit(1)", None, "b'0'"),
            ("0x6162", "binary(2)", None, "0x6162"),
            ("a\0b", "varchar(8)", None, "0x610062"),
            ("uuid()", "varchar(36)", Some("DEFAULT_GENERATED"), "uuid()"),
            ("CURRENT_TIMESTAMP(6)", "timestamp(6)", Some("on update CURRENT_TIMESTAMP(6)"), "CURRENT_TIMESTAMP(6)"),
        ] {
            assert_eq!(mysql(value, data_type, extra), shown);
        }
        let mariadb = |value: &str, version| default_sql(value.into(), "varchar(40)", None, Flavor::Mariadb, version);
        assert_eq!(mariadb("'Pending approval'", "10.11.6-MariaDB"), "'Pending approval'");
        assert_eq!(mariadb("Pending approval", "10.1.48-MariaDB"), "'Pending approval'");

        // Both are values, so a shared report shows neither.
        for (value, data_type, shown) in
            [("Pending approval", "varchar(40)", "'?'"), ("0x416C696365", "binary(5)", "?")]
        {
            let default = mysql(value, data_type, None);
            let grammar = culprit_mysql_portable::PROFILE.grammar();
            assert_eq!(culprit_model::sql::redact_expression_for_grammar(&default, grammar), shown);
        }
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
