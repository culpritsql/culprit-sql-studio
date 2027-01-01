//! PostgreSQL-family DDL syntax and maintenance semantics shared by both owners.
use culprit_check_kit::sql_lint::{split_statements, tokenize};
use culprit_model::dialect::GrammarProfile;

pub const AUTO_GENERATED_COLUMN_KEYWORDS: &[&str] =
    &["SERIAL", "BIGSERIAL", "SMALLSERIAL", "SERIAL4", "SERIAL8", "SERIAL2"];

pub const VOLATILE_DEFAULT_FUNCTIONS: &[&str] = &[
    "GEN_RANDOM_UUID",
    "UUID_GENERATE_V4",
    "UUID_GENERATE_V1",
    "UUID_GENERATE_V1MC",
    "RANDOM",
    "CLOCK_TIMESTAMP",
    "TIMEOFDAY",
    "UUID",
];

pub const TYPE_ALIASES: &[(&str, &str)] = &[
    ("int4", "integer"),
    ("serial", "integer"),
    ("int8", "bigint"),
    ("bigserial", "bigint"),
    ("int2", "smallint"),
    ("smallserial", "smallint"),
];

pub const TYPE_SPEC_ALIASES: &[(&str, &str)] = &[("bit varying", "varbit")];

pub const NON_COLUMN_ADD_KEYWORDS: &[&str] = &["EXCLUDE"];

pub const TRANSACTION_BEGIN_KEYWORDS: &[&str] = &["DEFERRABLE"];

/// Whether a PostgreSQL-family maintenance fix already includes a `VACUUM ... ANALYZE` option (never matching
/// quoted table names or comments).
pub fn vacuum_refreshes_statistics(sql: &str, grammar: &GrammarProfile) -> bool {
    split_statements(sql, grammar).iter().any(|stmt| {
        let Some(tokens) = tokenize(stmt, grammar) else { return false };
        let upper: Vec<String> = tokens.iter().map(|t| t.to_ascii_uppercase()).collect();
        if upper.first().map(String::as_str) != Some("VACUUM") {
            return false;
        }
        if upper.get(1).map(String::as_str) == Some("(") {
            let mut depth = 0usize;
            for tok in upper.iter().skip(1) {
                match tok.as_str() {
                    "(" => depth += 1,
                    ")" => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            break;
                        }
                    }
                    "ANALYZE" | "ANALYSE" if depth == 1 => return true,
                    _ => {}
                }
            }
            false
        } else {
            let mut pos = 1;
            while let Some(tok) = upper.get(pos).map(String::as_str) {
                if matches!(tok, "ANALYZE" | "ANALYSE") {
                    return true;
                }
                if matches!(tok, "FULL" | "FREEZE" | "VERBOSE") {
                    pos += 1;
                } else {
                    break;
                }
            }
            false
        }
    })
}

/// Whether a statement orders its rows by a constant. The servers of this family refuse that, and nobody notices before
/// a release and a login get to such a statement.
pub fn orders_by_a_constant(sql: &str) -> bool {
    let sql = sql.to_ascii_lowercase();
    ["true", "false", "null", "''"].iter().any(|constant| {
        let is_key = |before, behind| sql.contains(&format!("{before}{constant}{behind}"));
        is_key("order by ", " ") || is_key("order by ", ",") || is_key(",", " desc") || is_key(",", " asc")
    })
}

#[cfg(test)]
mod tests {
    use super::orders_by_a_constant;

    #[test]
    fn an_order_by_a_constant_is_found_wherever_it_stands() {
        for order in [
            "ORDER BY true DESC,r.id",
            "ORDER BY false,r.id",
            "ORDER BY r.id,true DESC,r.name",
            "ORDER BY r.id,NULL ASC",
        ] {
            assert!(orders_by_a_constant(&format!("SELECT r.id FROM t r {order} LIMIT 1")), "{order}");
        }
        for order in ["ORDER BY r.is_true DESC", "ORDER BY (r.ok IS TRUE) DESC,r.id", "ORDER BY 1 DESC"] {
            assert!(!orders_by_a_constant(&format!("SELECT true,NULL AS none FROM t r {order} LIMIT 1")), "{order}");
        }
    }
}
