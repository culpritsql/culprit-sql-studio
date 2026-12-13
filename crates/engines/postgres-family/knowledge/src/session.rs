//! Driver-neutral execution and EXPLAIN contracts. Session owners supply capabilities and wording.

pub use crate::read_sql::{ExplainCapabilities, ExplainMode, GenericExplain, NativeRow};

pub struct ReadRows<Row> {
    pub rows: Vec<Row>,
    pub complete: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explain_uses_only_the_supplied_options_and_suffix() {
        let caps = ExplainCapabilities {
            actual_option: Some("DETAIL"),
            generic: GenericExplain::PreparedFallback,
            statement_suffix: "",
        };
        assert_eq!(caps.sql(ExplainMode::Generic, "SELECT 1"), None);
        let actual = caps.sql(ExplainMode::Actual, "SELECT 1").unwrap();
        assert!(actual.starts_with("EXPLAIN (ANALYZE, DETAIL, VERBOSE, FORMAT JSON) "));
        assert!(actual.ends_with("/* culprit */"));
    }
}
