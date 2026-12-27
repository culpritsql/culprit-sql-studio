//! Statement-local retry evidence supplied with exact integral counters.

use culprit_model::Counter;

use crate::docdb::NodeId;
use culprit_check_kit::own_statement_counts::OwnStatementCounts;
use culprit_model::{
    GrammarProfile, Metric, Severity,
    finding::{Actionability, Confidence},
    format, key,
    own_facts::ShareOwn,
    t,
};
use culprit_protocol::StatementPoint;

const MIN_CALLS: u64 = 10;
const MIN_RETRIES: u64 = 10;
const CALLS_PER_RETRY: u64 = 2;

/// One original native statement population. A call may retry more than once.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners,
)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_yugabyte_portable::ID)]
pub struct StatementRetryCounts {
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

impl OwnStatementCounts for StatementRetryCounts {
    fn counted(point: &StatementPoint<'_>) -> Option<Self> {
        crate::statement_metrics::statement_retries(point)
    }

    fn metrics(&self) -> Vec<Metric> {
        [
            (key!("view.statement_work.outcome.retries"), self.total),
            (key!("view.statement_work.outcome.conflicts"), self.conflicts),
            (key!("view.statement_work.outcome.read_restarts"), self.read_restarts),
        ]
        .into_iter()
        .filter_map(|(label, value)| Some(Metric::said_text(label, digits(value?))))
        .collect()
    }
}

/// Numbers name nobody, so a shared copy has them all.
impl ShareOwn for StatementRetryCounts {
    fn share(&mut self, _: &GrammarProfile) {}
}

impl StatementRetryCounts {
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

    /// Missing reason columns stay absent. An inconsistent total cannot be reported or graded.
    pub fn recorded(self) -> Option<Self> {
        if self.total.is_some() {
            self.checked_total()?;
        } else if self.conflicts.is_none() && self.read_restarts.is_none() {
            return None;
        }
        Some(self)
    }

    pub fn checked_total(&self) -> Option<Counter> {
        let total = self.total?;
        let known = self.conflicts.map_or(0, Counter::get).checked_add(self.read_restarts.map_or(0, Counter::get))?;
        (known <= total.get()).then_some(total)
    }

    /// All four operands come from the same admitted statement row and counter population.
    pub fn decide<'a>(&self, calls: Counter, node: &'a NodeId, stopped: bool) -> Option<RetryCase<'a>> {
        let total = self.checked_total()?;
        frequent(calls.get(), total).then_some(RetryCase {
            calls,
            total,
            conflicts: self.conflicts,
            read_restarts: self.read_restarts,
            node,
            stopped,
        })
    }
}

pub fn frequent(calls: u64, total: Counter) -> bool {
    calls >= MIN_CALLS && total.get() >= MIN_RETRIES && total.get() >= calls.div_ceil(CALLS_PER_RETRY)
}

pub fn exact_calls(executions: f64) -> Option<u64> {
    (executions.fract() == 0.0 && (MIN_CALLS as f64..(1u64 << 53) as f64).contains(&executions))
        .then_some(executions as u64)
}

impl RetryCase<'_> {
    pub fn verdict(&self) -> (Severity, Confidence, Actionability) {
        retry_verdict(self.stopped)
    }

    pub fn title(&self, query: &str) -> String {
        retry_title(query)
    }

    pub fn summary(&self) -> String {
        retry_summary(self.calls.get(), self.total, self.conflicts, self.read_restarts, self.node.as_str())
    }
}

pub fn retry_verdict(stopped: bool) -> (Severity, Confidence, Actionability) {
    (Severity::Low, Confidence::High, if stopped { Actionability::History } else { Actionability::Information })
}

pub fn retry_title(query: &str) -> String {
    t!("check.internal_retries.title", query = query)
}

pub fn retry_summary(
    calls: u64,
    total: Counter,
    conflicts: Option<Counter>,
    read_restarts: Option<Counter>,
    node: &str,
) -> String {
    let mut summary = vec![t!(
        "check.internal_retries.summary",
        retries = digits(total),
        calls = digits(Counter::new(calls)),
        node = node
    )];
    if let Some(count) = conflicts {
        summary.push(t!("check.internal_retries.reasons.conflict", count = digits(count)));
    }
    if let Some(count) = read_restarts {
        summary.push(t!("check.internal_retries.reasons.restart", count = digits(count)));
    }
    summary.join(" ")
}

pub fn retry_recommendation() -> (String, String) {
    (t!("check.internal_retries.fix"), t!("check.internal_retries.verify"))
}

fn digits(count: Counter) -> String {
    format::digits(count.get().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_retry_counts_keep_the_low_bit_above_the_float_limit() {
        let retries = StatementRetryCounts::from_native(Some("9007199254740993"), Some("0"), None).unwrap();
        assert_eq!(retries.total, Some(Counter::new(9_007_199_254_740_993)));
        assert_eq!(retries.conflicts, Some(Counter::new(0)));
        assert_eq!(retries.read_restarts, None);
        assert!(StatementRetryCounts::from_native(Some("1.0"), None, None).is_err());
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
            let counts =
                StatementRetryCounts { total: retries.map(Counter::new), conflicts: None, read_restarts: None };
            let case = counts.decide(Counter::new(calls), &node, true);
            assert_eq!(case.is_some(), expected);
            if let Some(case) = case {
                assert_eq!(case.verdict(), (Severity::Low, Confidence::High, Actionability::History));
            }
        }
    }
}

#[cfg(test)]
mod exact_retry_counts {
    use super::*;

    #[test]
    fn report_and_grade_share_the_same_exact_retry_population_without_inventing_a_total() {
        let counts = StatementRetryCounts::from_native(None, None, Some("9007199254740993")).unwrap();
        assert_eq!(counts.recorded(), Some(counts));
        assert_eq!(counts.checked_total(), None);
        let wire = serde_json::to_value(counts).unwrap();
        assert_eq!(wire["read_restarts"], "9007199254740993");
        assert!(wire["total"].is_null());
        let mut malformed = wire;
        malformed["conflicts"] = serde_json::json!("not a native count");
        assert!(serde_json::from_value::<StatementRetryCounts>(malformed).is_err());
        let over_total = StatementRetryCounts { total: Some(Counter::new(1)), ..counts };
        assert_eq!(over_total.checked_total(), None);
        assert_eq!(over_total.recorded(), None);
        assert!(StatementRetryCounts::from_native(None, None, None).unwrap().recorded().is_none());
    }

    #[test]
    fn reasons_are_exact_and_missing_totals_do_not_become_zero() {
        let checked_total =
            |total, conflicts, read_restarts| StatementRetryCounts { total, conflicts, read_restarts }.checked_total();
        let measured_total = Counter::new(9_007_199_254_740_993);
        let measured_reason = Counter::new(9_007_199_254_740_992);
        assert_eq!(
            checked_total(Some(measured_total), Some(measured_reason), Some(Counter::new(1))),
            Some(measured_total)
        );
        assert_eq!(checked_total(Some(measured_reason), Some(measured_total), None), None);
        assert_eq!(
            checked_total(Some(Counter::new(u64::MAX)), Some(Counter::new(u64::MAX)), Some(Counter::new(1))),
            None
        );
        assert_eq!(checked_total(None, Some(Counter::new(0)), None), None);
        assert_eq!(checked_total(Some(Counter::new(0)), None, None), Some(Counter::new(0)));
        assert!(frequent(20, measured_total));
        assert!(!frequent(20, Counter::new(0)));
    }
}
