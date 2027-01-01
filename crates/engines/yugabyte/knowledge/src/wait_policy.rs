//! Native wait evidence and the caveats attached to a wait report.
use culprit_check_kit::recorded_waits::IntervalHistoryPolicy;
use culprit_check_kit::wait_policy::{DashboardWaitPolicy, WaitPolicy};
use culprit_protocol::wait_semantics::WaitRules;

pub static RULES: WaitRules = WaitRules {
    // YSQL has it from PostgreSQL.
    client_output: &["Client: ClientWrite"],
    mechanism_for: |_| None,
    class_for: crate::activity::native_wait_class,
    commit_stage_for: |_| None,
    commit_counter_for: |_, _, _| None,
};

pub static WAITS: WaitPolicy = WaitPolicy {
    dashboard: DashboardWaitPolicy::Unavailable {
        explanation: culprit_model::key!("view.dashboard.waits.yugabyte"),
        source: Some(crate::scan_sources::ACTIVITY_HISTORY.name),
    },
    history: IntervalHistoryPolicy::NONE,
    local_words: None,
    report_notes: |_| vec![culprit_model::t!("view.waits.note.yugabyte")],
};
