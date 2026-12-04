//! Driver-neutral execution and EXPLAIN contracts. Session owners supply capabilities and wording.

use std::future::Future;

use culprit_model::Result;
use culprit_protocol::SettledSession;

pub use culprit_postgres_family_portable::read_sql::{ExplainCapabilities, ExplainMode, GenericExplain, NativeRow};

/// Supplies data separately from the native SQL template.
pub enum Parameter<'a> {
    Text(&'a str),
    TextArray(&'a [&'a str]),
    SignedIntegerArray(&'a [i64]),
}

pub struct ReadRows<Row> {
    pub rows: Vec<Row>,
    pub complete: bool,
}

/// The transport bounds row retention and drains late failures. A truncated prefix sets complete to false.
/// Generation, completion and shutdown are owned by the session implementation.
pub trait ReadSession: SettledSession {
    type Row: NativeRow + Send;

    fn read<'a>(
        &'a mut self,
        sql: &'a str,
        parameters: &'a [Parameter<'a>],
        limit: u32,
    ) -> impl Future<Output = Result<ReadRows<Self::Row>>> + Send + 'a;
}

pub(crate) fn bounded_rows(limit: u32) -> u32 {
    limit.min(culprit_model::limits::MAX_CAPTURE_ROWS)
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
