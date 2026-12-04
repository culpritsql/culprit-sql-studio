//! Statement-local retry evidence supplied with exact integral counters.

use culprit_model::Counter;

use crate::docdb::NodeId;
use culprit_model::{
    Severity,
    finding::{Actionability, Confidence},
    format, t,
};

const MIN_CALLS: u64 = 10;
const MIN_RETRIES: u64 = 10;
const CALLS_PER_RETRY: u64 = 2;

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_yugabyte_portable::ID)]
#[derive(Default)]
pub struct RetryCounts {
    pub total: Option<Counter>,
    pub conflicts: Option<Counter>,
    pub read_restarts: Option<Counter>,
}

pub struct RetryCase<'a> {
    pub calls: Counter,
    pub total: Counter,
    pub conflicts: Option<Counter>,
    pub read_restarts: Option<Counter>,
    pub node: &'a NodeId,
    pub stopped: bool,
}

impl RetryCounts {
    /// The native decoder passes the exact integer text for columns known to exist in this instrumentation layout.
    pub fn from_native(
        total: Option<&str>,
        conflicts: Option<&str>,
        read_restarts: Option<&str>,
    ) -> culprit_model::Result<Self> {
        Ok(Self {
            total: total.map(Counter::parse).transpose()?,
            conflicts: conflicts.map(Counter::parse).transpose()?,
            read_restarts: read_restarts.map(Counter::parse).transpose()?,
        })
    }

    /// All four operands come from the same admitted statement row and counter population.
    pub fn decide<'a>(&self, calls: Counter, node: &'a NodeId, stopped: bool) -> Option<RetryCase<'a>> {
        let total = self.total?;
        (calls.get() >= MIN_CALLS && total.get() >= MIN_RETRIES && total.get() >= calls.get().div_ceil(CALLS_PER_RETRY))
            .then_some(RetryCase {
                calls,
                total,
                conflicts: self.conflicts,
                read_restarts: self.read_restarts,
                node,
                stopped,
            })
    }
}

impl RetryCase<'_> {
    pub fn verdict(&self) -> (Severity, Confidence, Actionability) {
        (
            Severity::Low,
            Confidence::High,
            if self.stopped { Actionability::History } else { Actionability::Information },
        )
    }

    pub fn title(&self, query: &str) -> String {
        t!("check.internal_retries.title", query = query)
    }

    pub fn summary(&self) -> String {
        let mut summary = vec![t!(
            "check.internal_retries.summary",
            retries = digits(self.total),
            calls = digits(self.calls),
            node = self.node.as_str()
        )];
        if let Some(count) = self.conflicts {
            summary.push(t!("check.internal_retries.reasons.conflict", count = digits(count)));
        }
        if let Some(count) = self.read_restarts {
            summary.push(t!("check.internal_retries.reasons.restart", count = digits(count)));
        }
        summary.join(" ")
    }

    pub fn recommendation(&self) -> (String, String) {
        (t!("check.internal_retries.fix"), t!("check.internal_retries.verify"))
    }
}

fn digits(count: Counter) -> String {
    format::digits(count.get().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_retry_counts_keep_the_low_bit_above_the_float_limit() {
        let retries = RetryCounts::from_native(Some("9007199254740993"), Some("0"), None).unwrap();
        assert_eq!(retries.total, Some(Counter::new(9_007_199_254_740_993)));
        assert_eq!(retries.conflicts, Some(Counter::new(0)));
        assert_eq!(retries.read_restarts, None);
        assert!(RetryCounts::from_native(Some("1.0"), None, None).is_err());
    }

    #[test]
    fn retry_verdicts_use_exact_counts_and_keep_unknown_separate() {
        let node = NodeId::parse("0123456789abcdef0123456789abcdef").unwrap();
        for (calls, retries, expected) in [
            (240, Some(1352), true),
            (240, Some(0), false),
            (21, Some(10), false),
            (20, Some(10), true),
            (9, Some(30), false),
            (20, None, false),
            (u64::MAX, Some(u64::MAX / 2), false),
            (u64::MAX, Some(u64::MAX / 2 + 1), true),
        ] {
            let counts = RetryCounts { total: retries.map(Counter::new), ..Default::default() };
            let case = counts.decide(Counter::new(calls), &node, true);
            assert_eq!(case.is_some(), expected);
            if let Some(case) = case {
                assert_eq!(case.verdict(), (Severity::Low, Confidence::High, Actionability::History));
            }
        }
    }
}
