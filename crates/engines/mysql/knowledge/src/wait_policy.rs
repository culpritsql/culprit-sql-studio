//! Native wait evidence and the caveats attached to a wait report.
use culprit_check_kit::recorded_waits::IntervalHistoryPolicy;
use culprit_check_kit::wait_policy::{MissingWaitEvidence, WaitPolicy};
use culprit_protocol::wait_semantics::WaitRules;

pub static WAITS: WaitPolicy = WaitPolicy {
    rules: WaitRules {
        client_output: None,
        mechanism_for: |_| None,
        class_for: crate::activity::native_wait_class,
        commit_stage_for: |_| None,
        commit_counter_for: |source, _, counter| crate::operations::redo_counter(source, counter),
    },
    missing: MissingWaitEvidence::InstrumentedWaits,
    history: IntervalHistoryPolicy::NONE,
    local_words: None,
    display_labels: &[],
    report_notes: |input| crate::checks::wait_report_notes(input.server),
};
