//! Driver-neutral execution and EXPLAIN contracts. Session owners supply capabilities and wording.

use std::future::Future;

use culprit_model::Result;
use culprit_protocol::{CollectionBudget, SettledSession};

pub trait NativeRow {
    /// Outer absence is an unknown column, inner absence is SQL NULL.
    fn value(&self, column: &str) -> Option<Option<&str>>;
}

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GenericExplain {
    Native,
    PreparedFallback,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExplainMode {
    Estimated,
    Actual,
    Generic,
}

/// Native probe facts supplied by the owner. Preparation and transaction protection remain in the provider.
#[derive(Clone, Copy)]
pub struct ExplainCapabilities {
    pub actual_option: Option<&'static str>,
    pub generic: GenericExplain,
    pub statement_suffix: &'static str,
}

impl ExplainCapabilities {
    /// Called only after the provider qualifies one statement and its required permissions.
    /// No text command is supplied for the prepared generic fallback.
    pub fn sql(self, mode: ExplainMode, statement: &str) -> Option<String> {
        let options = match mode {
            ExplainMode::Estimated => "FORMAT JSON, VERBOSE".into(),
            ExplainMode::Generic => match self.generic {
                GenericExplain::Native => "GENERIC_PLAN, FORMAT JSON, VERBOSE".into(),
                GenericExplain::PreparedFallback => return None,
            },
            ExplainMode::Actual => match self.actual_option {
                Some(option) => format!("ANALYZE, {option}, VERBOSE, FORMAT JSON"),
                None => "ANALYZE, VERBOSE, FORMAT JSON".into(),
            },
        };
        let suffix = self.statement_suffix;
        Some(format!("EXPLAIN ({options}) {statement}\n{suffix} /* culprit */"))
    }
}

pub(crate) fn bounded_rows(limit: u32) -> u32 {
    limit.min(CollectionBudget::upper_limits().max_snapshot_rows)
}

pub(crate) fn iso_micros(expression: &str) -> String {
    format!("pg_catalog.to_char(({expression}) AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')")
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
