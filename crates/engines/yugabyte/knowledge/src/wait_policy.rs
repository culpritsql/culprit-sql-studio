//! Native wait evidence and the caveats attached to a wait report.
use culprit_check_kit::recorded_waits::IntervalHistoryPolicy;
use culprit_check_kit::wait_policy::{MissingWaitEvidence, WaitPolicy};
use culprit_protocol::wait_semantics::WaitRules;

pub static WAITS: WaitPolicy = WaitPolicy {
    rules: WaitRules {
        client_output: None,
        mechanism_for: |_| None,
        class_for: crate::family::activity::wait_class,
        commit_stage_for: |_| None,
        commit_counter_for: |_, _, _| None,
    },
    missing: MissingWaitEvidence::Unavailable {
        explanation: culprit_model::key!("view.dashboard.waits.yugabyte"),
        source: Some(crate::scan_sources::ACTIVITY_HISTORY.name),
    },
    history: IntervalHistoryPolicy::NONE,
    local_words: None,
    display_labels: &[],
    report_notes: |_| vec![culprit_model::t!("view.waits.note.yugabyte")],
};
