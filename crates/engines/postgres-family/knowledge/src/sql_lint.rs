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

/// What stands before each limit of a statement that nothing puts in an order: the query up to there, from the parenthesis
/// in which it begins. Above its limit, the server gives any rows. An order inside an aggregate, a window or another query
/// says nothing about this one. Only for statements without a text in quotes that has one of these words or a parenthesis.
pub fn limits_without_an_order(sql: &str) -> Vec<&str> {
    let bytes = sql.as_bytes();
    let is_name = |at: usize| bytes.get(at).is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_');
    let is_word = |at: usize, word: &str| {
        let end = at + word.len();
        bytes.get(at..end).is_some_and(|found| found.eq_ignore_ascii_case(word.as_bytes()))
            && !(at > 0 && is_name(at - 1))
            && !is_name(end)
    };
    let mut found = Vec::new();
    // Where each query around this place begins, and whether it has an order by now.
    let mut around = vec![(0, false)];
    for at in 0..bytes.len() {
        match bytes[at] {
            b'(' => around.push((at + 1, false)),
            b')' if around.len() > 1 => _ = around.pop(),
            _ => {}
        }
        let Some((begin, is_ordered)) = around.last_mut() else { continue };
        if is_word(at, "ORDER") {
            *is_ordered = true;
        } else if is_word(at, "LIMIT") && !*is_ordered {
            found.push(sql[*begin..at].trim());
        } else if is_word(at, "UNION") {
            *is_ordered = false;
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::{limits_without_an_order, orders_by_a_constant};

    #[test]
    fn a_limit_needs_an_order_of_its_own_query() {
        for (sql, unordered) in [
            ("SELECT id FROM t ORDER BY id LIMIT 5", &[][..]),
            ("SELECT id FROM t\n order by id\n limit 5", &[]),
            ("SELECT id,reorder,limits FROM t", &[]),
            ("SELECT id FROM t LIMIT 5", &["SELECT id FROM t"]),
            ("SELECT id,reorder FROM t LIMIT 5", &["SELECT id,reorder FROM t"]),
            // The order of a window, of an aggregate and of another query isn't the one of the rows.
            ("SELECT count(*) OVER (ORDER BY id) FROM t LIMIT 5", &["SELECT count(*) OVER (ORDER BY id) FROM t"]),
            ("SELECT array_agg(id ORDER BY id) FROM t LIMIT 5", &["SELECT array_agg(id ORDER BY id) FROM t"]),
            (
                "SELECT * FROM (SELECT id FROM t ORDER BY id) s LIMIT 5",
                &["SELECT * FROM (SELECT id FROM t ORDER BY id) s"],
            ),
            (
                "(SELECT 1 FROM t ORDER BY 1) UNION ALL SELECT 2 FROM t LIMIT 5",
                &["(SELECT 1 FROM t ORDER BY 1) UNION ALL SELECT 2 FROM t"],
            ),
            // And the one outside comes too late.
            ("SELECT * FROM (SELECT id FROM t LIMIT 5) s ORDER BY id LIMIT 3", &["SELECT id FROM t"]),
            ("SELECT (SELECT a FROM t LIMIT 1),(SELECT b FROM t LIMIT 1)", &["SELECT a FROM t", "SELECT b FROM t"]),
        ] {
            assert_eq!(limits_without_an_order(sql), unordered, "{sql}");
        }
    }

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
