//! Native wait evidence and the caveats attached to a wait report.
use crate::query_store::QueryStoreReadMode;
use culprit_check_kit::recorded_waits::IntervalHistoryPolicy;
use culprit_check_kit::wait_policy::{MissingWaitEvidence, WaitPolicy, WaitReportInput};
use culprit_model::t;

pub static WAITS: WaitPolicy = WaitPolicy {
    rules: crate::activity::waits::RULES,
    missing: MissingWaitEvidence::WaitCounters,
    history: IntervalHistoryPolicy {
        is_interval_history: |kind| matches!(kind, Some(culprit_model::WorkloadKind::IntervalHistory)),
        chatty_locks_key: Some(culprit_model::catalog_key!("check.chatty_query.locks.query_store")),
        planning_caveat_key: Some(culprit_model::catalog_key!("check.planning_time.caveat.query_store")),
        unstable_verify_key: Some(culprit_model::catalog_key!("check.unstable_query.verify.query_store")),
        unstable_waits_fix_key: Some(culprit_model::catalog_key!("check.unstable_query.fix.query_store_waits")),
        prefers_interval_waits_fix: true,
        interval_window_key: Some(culprit_model::catalog_key!("support.window.query_store_intervals")),
    },
    local_words: None,
    display_labels: &[],
    report_notes,
};

fn report_notes(input: WaitReportInput<'_>) -> Vec<String> {
    use culprit_model::coverage::SourceState::{Collected, Empty, Unavailable};

    if input.scope != culprit_model::waits::WaitScope::SinceStartup {
        return Vec::new();
    }
    let totals = if input.server.platform().is_some_and(|p| p.is_azure_sql_database()) {
        t!("view.waits.query_store.database_totals")
    } else {
        t!("view.waits.query_store.totals")
    };
    let state = input.setting("query_store_options.actual_state_desc").map(|s| s.value.to_ascii_uppercase());
    let mode = state.as_deref().and_then(QueryStoreReadMode::from_native);
    let options = input.source_outcome(crate::sources::QUERY_STORE_SETTINGS.name);
    let saved_reason = |source: &culprit_model::coverage::SourceOutcome| {
        source.reason.as_ref().map(|reason| reason.message().render())
    };
    let azure = input.server.platform().is_some_and(|p| p.is_azure_sql());
    let major: u32 = input.server.version.split('.').next().and_then(|v| v.parse().ok()).unwrap_or(0);
    let sentences = if let Some(source) = options.filter(|source| source.state == Unavailable) {
        let reason = saved_reason(source).unwrap_or_else(|| t!("provider.mssql.capability.query_store_options"));
        vec![totals, reason]
    } else if !azure && major > 0 && major < 14 {
        vec![totals, t!("view.waits.query_store.old_version", product = &input.server.product)]
    } else if state.as_deref() == Some("OFF") {
        let sql =
            "ALTER DATABASE CURRENT SET QUERY_STORE = ON (OPERATION_MODE = READ_WRITE, WAIT_STATS_CAPTURE_MODE = ON);";
        vec![totals, t!("view.waits.query_store.off", sql = sql)]
    } else if mode.is_none() {
        let reason = match state {
            Some(native) => t!("provider.mssql.capability.query_store_state", state = &native, native = &native),
            None => t!("provider.mssql.capability.query_store_options"),
        };
        vec![totals, reason]
    } else {
        let capture = input.setting("query_store_options.wait_stats_capture_mode_desc");
        match capture.map(|setting| setting.value.to_ascii_uppercase()).as_deref() {
            Some("ON") => match input.source_outcome(culprit_model::coverage::sources::QUERY_WAITS) {
                Some(source) if matches!(source.state, Collected | Empty) => {
                    vec![t!("view.waits.query_store.no_waits"), totals]
                }
                Some(source) if let Some(reason) = saved_reason(source) => vec![totals, reason],
                _ => vec![totals],
            },
            Some("OFF") if mode == Some(QueryStoreReadMode::ReadCaptureSecondary) => {
                vec![totals, t!("common.query_store.primary_configuration")]
            }
            Some("OFF") => {
                let sql = "ALTER DATABASE CURRENT SET QUERY_STORE (WAIT_STATS_CAPTURE_MODE = ON);";
                vec![
                    t!("view.waits.query_store.not_capturing"),
                    totals,
                    t!("view.waits.query_store.turn_on", sql = sql),
                ]
            }
            _ => {
                let reason =
                    options.and_then(saved_reason).unwrap_or_else(|| t!("provider.mssql.query_waits.not_captured"));
                vec![totals, reason]
            }
        }
    };
    vec![sentences.join(" ")]
}
