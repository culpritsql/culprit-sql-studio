//! PostgreSQL-family planner requests. The driver owns transactions, savepoints and wire decoration.
use culprit_model::Result;
use culprit_protocol::{
    CollectionStop,
    text_query::{QueryRead, Row},
};

pub const PREPARED_NAME: &str = "culprit_generic_plan";

pub fn estimated(statement: &str) -> String {
    format!("EXPLAIN (FORMAT JSON, VERBOSE) {statement}")
}

pub fn actual(statement: &str, option: &str) -> String {
    format!("EXPLAIN (ANALYZE, {option}, VERBOSE, FORMAT JSON) {statement}")
}

pub fn generic(statement: &str) -> String {
    format!("EXPLAIN (FORMAT JSON, VERBOSE, GENERIC_PLAN) {statement}")
}

pub fn prepared(parameters: u16) -> String {
    let args =
        if parameters == 0 { String::new() } else { format!("({})", vec!["NULL"; usize::from(parameters)].join(", ")) };
    estimated(&format!("EXECUTE {PREPARED_NAME}{args}"))
}

pub async fn server_version(reader: &mut dyn QueryRead) -> Result<u32> {
    let rows = reader.query("SELECT current_setting('server_version_num') AS v", 2).await?;
    let version = unsigned(&rows, "v")?;
    if version == 0 {
        return Err(CollectionStop::InvalidPage.error());
    }
    Ok(version)
}

pub async fn pending(reader: &mut dyn QueryRead) -> Result<bool> {
    let sql = format!("SELECT 1 AS left FROM pg_catalog.pg_prepared_statements WHERE name = '{PREPARED_NAME}'");
    let rows = reader.query(&sql, 2).await?;
    match rows.as_slice() {
        [] => Ok(false),
        [row] if row.value("left") == Some(Some("1")) => Ok(true),
        _ => Err(CollectionStop::InvalidPage.error()),
    }
}

pub async fn parameters(reader: &mut dyn QueryRead) -> Result<u16> {
    let sql = format!(
        "SELECT coalesce(pg_catalog.array_length(parameter_types, 1), 0) AS n FROM pg_catalog.pg_prepared_statements WHERE name = '{PREPARED_NAME}'"
    );
    let rows = reader.query(&sql, 2).await?;
    unsigned(&rows, "n")
}

/// The server returns one unsigned integer. No evidence, NULL or overflow is never zero.
fn unsigned<T: std::str::FromStr>(rows: &[Row], column: &str) -> Result<T> {
    let [row] = rows else {
        return Err(CollectionStop::InvalidPage.error());
    };
    row.unsigned_text(column)?.and_then(|value| value.parse().ok()).ok_or_else(|| CollectionStop::InvalidPage.error())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn prepared_plan_retains_the_exact_arity() {
        assert_eq!(prepared(0), estimated("EXECUTE culprit_generic_plan"));
        assert_eq!(prepared(2), estimated("EXECUTE culprit_generic_plan(NULL, NULL)"));
    }
    #[test]
    fn unsupported_native_counts_are_never_an_empty_parameter_list() {
        let field = |value: Option<&str>| Row::from_fields([("n".into(), value.map(str::to_owned))]);
        assert_eq!(unsigned::<u16>(&[field(Some("0"))], "n").unwrap(), 0);
        for rows in [vec![], vec![Row::from_fields([])], vec![field(None)], vec![field(Some("2")), field(Some("1"))]] {
            assert!(unsigned::<u16>(&rows, "n").is_err());
        }
        for value in ["-1", "1.5", "00", "NaN", "65536"] {
            assert!(unsigned::<u16>(&[field(Some(value))], "n").is_err());
        }
    }
    #[test]
    fn explain_uses_only_the_supplied_options_and_leaves_tagging_to_transport() {
        assert_eq!(actual("SELECT 1", "DETAIL"), "EXPLAIN (ANALYZE, DETAIL, VERBOSE, FORMAT JSON) SELECT 1");
        assert_eq!(generic("SELECT 1"), "EXPLAIN (FORMAT JSON, VERBOSE, GENERIC_PLAN) SELECT 1");
    }
}
