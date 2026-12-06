//! SQL and decoded row shapes shared with the wire adapter. Capture framing stays in Knowledge.

pub mod activity;
pub mod catalog;
pub mod settings;
pub mod statements;

pub(crate) fn bounded_rows(limit: u32) -> u32 {
    limit.min(culprit_model::limits::MAX_CAPTURE_ROWS)
}

pub fn iso_micros(expression: &str) -> String {
    format!("pg_catalog.to_char(({expression}) AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')")
}

pub use culprit_protocol::{GenericExplain, NativeRow};

pub const MIN_GENERIC_VERSION: u32 = 120_000;
pub const NATIVE_GENERIC_VERSION: u32 = 160_000;

/// Generic-plan support by server compatibility version (`server_version_num`).
pub fn generic_explain_mode(version: u32) -> Option<GenericExplain> {
    if version < MIN_GENERIC_VERSION {
        None
    } else if version >= NATIVE_GENERIC_VERSION {
        Some(GenericExplain::Native)
    } else {
        Some(GenericExplain::PreparedFallback)
    }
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
