//! Native wait evidence and the caveats attached to a wait report.
use culprit_check_kit::recorded_waits::IntervalHistoryPolicy;
use culprit_check_kit::wait_policy::{DashboardWaitPolicy, WaitPolicy};
use culprit_protocol::wait_semantics::WaitRules;

pub static RULES: WaitRules = WaitRules {
    client_output: crate::activity::CLIENT_WAIT_STATES,
    mechanism_for: |_| None,
    class_for: crate::activity::native_wait_class,
    commit_stage_for: |_| None,
    commit_counter_for: |source, _, counter| crate::operations::redo_counter(source, counter),
};

pub static WAITS: WaitPolicy = WaitPolicy {
    dashboard: DashboardWaitPolicy::InstrumentedWaits {
        slow_log_locks: |family, total_ms| {
            culprit_model::t!(
                "view.dashboard.waits.mysql_lock_time",
                family = family,
                duration = culprit_model::format::duration(total_ms)
            )
        },
    },
    history: IntervalHistoryPolicy::NONE,
    local_words: None,
    report_notes: |input| crate::checks::wait_report_notes(input.server),
};
