//! Native wait evidence and the caveats attached to a wait report.
use culprit_check_kit::recorded_waits::IntervalHistoryPolicy;
use culprit_check_kit::wait_policy::{DashboardWaitPolicy, WaitPolicy};
use culprit_protocol::wait_semantics::WaitRules;

pub static RULES: WaitRules = WaitRules::NONE;

pub static WAITS: WaitPolicy = WaitPolicy {
    dashboard: DashboardWaitPolicy::Unavailable { explanation: crate::guidance::MISSING_WAIT_EVIDENCE, source: None },
    history: IntervalHistoryPolicy::NONE,
    local_words: None,
    display_labels: &[],
    report_notes: |_| Vec::new(),
};
