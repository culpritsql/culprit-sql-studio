//! Native wait evidence and the caveats attached to a wait report.
use crate::query_store::{QueryStoreReadMode, RecordedMode, WaitCapture, settings};
use culprit_check_kit::recorded_waits::IntervalHistoryPolicy;
use culprit_check_kit::wait_policy::{DashboardWaitPolicy, WaitPolicy, WaitReportInput};
use culprit_model::coverage::SourceOutcome;
use culprit_model::t;

pub use crate::activity::waits::RULES;

pub static WAITS: WaitPolicy = WaitPolicy {
    dashboard: DashboardWaitPolicy::WaitCounters { database_only: database_only_counters },
    history: IntervalHistoryPolicy {
        interval_source: |kind| {
            matches!(kind, Some(culprit_model::WorkloadKind::IntervalHistory))
                .then_some(crate::read_sources::query_store::QUERY_STORE.reads)
        },
        chatty_locks_key: Some(culprit_model::catalog_key!("core.engines.mssql.query_store.lock_share")),
        planning_caveat_key: Some(culprit_model::catalog_key!("core.engines.mssql.query_store.first_compile")),
        unstable_verify_key: Some(culprit_model::catalog_key!("core.engines.mssql.query_store.compare_windows")),
        unstable_waits_fix_key: Some(culprit_model::catalog_key!("core.engines.mssql.query_store.interval_waits")),
        prefers_interval_waits_fix: true,
        interval_window_key: Some(culprit_model::catalog_key!("core.engines.mssql.query_store.whole_intervals")),
    },
    local_words: None,
    report_notes,
};

fn database_only_counters(server: &culprit_model::ServerInfo) -> bool {
    server.platform().is_some_and(|p| p.is_azure_sql_database())
}

fn report_notes(input: WaitReportInput<'_>) -> Vec<String> {
    if input.scope != culprit_model::waits::WaitScope::SinceStartup {
        return Vec::new();
    }
    let totals = if database_only_counters(input.server) {
        t!("view.waits.query_store.database_totals")
    } else {
        t!("view.waits.query_store.totals")
    };
    vec![query_store_notes(&input, totals).join(" ")]
}

fn saved_reason(source: &SourceOutcome) -> Option<String> {
    source.reason.as_ref().map(|reason| reason.message().render())
}

fn query_store_notes(input: &WaitReportInput<'_>, totals: String) -> Vec<String> {
    use culprit_model::coverage::SourceState::Unavailable;

    let options = input.source_outcome(crate::sources::QUERY_STORE_SETTINGS.name);
    if let Some(source) = options.filter(|source| source.state == Unavailable) {
        let reason = saved_reason(source).unwrap_or_else(|| t!("provider.mssql.capability.query_store_options"));
        return vec![totals, reason];
    }
    const FIRST_WAIT_CAPTURE_MAJOR: u32 = 14;
    let azure = input.server.platform().is_some_and(|p| p.is_azure_sql());
    let major = input.server.version.split('.').next().and_then(|v| v.parse::<u32>().ok());
    if !azure && major.is_some_and(|major| (1..FIRST_WAIT_CAPTURE_MAJOR).contains(&major)) {
        return vec![totals, t!("view.waits.query_store.old_version", product = &input.server.product)];
    }

    let state = input.setting(settings::ACTUAL_STATE).map(|s| s.value.as_str());
    match state.and_then(RecordedMode::from_setting) {
        Some(RecordedMode::Off) => {
            let sql = "ALTER DATABASE CURRENT SET QUERY_STORE = ON (OPERATION_MODE = READ_WRITE, WAIT_STATS_CAPTURE_MODE = ON);";
            vec![totals, t!("view.waits.query_store.off", sql = sql)]
        }
        Some(RecordedMode::Readable(mode)) => capture_notes(input, totals, mode, options),
        None => {
            let reason = match state.map(str::to_ascii_uppercase) {
                Some(native) => t!("provider.mssql.capability.query_store_state", state = &native, native = &native),
                None => t!("provider.mssql.capability.query_store_options"),
            };
            vec![totals, reason]
        }
    }
}

fn capture_notes(
    input: &WaitReportInput<'_>,
    totals: String,
    mode: QueryStoreReadMode,
    options: Option<&SourceOutcome>,
) -> Vec<String> {
    use culprit_model::coverage::SourceState::{Collected, Empty};

    match input.setting(settings::WAIT_MODE).and_then(|row| WaitCapture::from_setting(&row.value)) {
        Some(WaitCapture::Enabled) => match input.source_outcome(culprit_model::coverage::sources::QUERY_WAITS) {
            Some(source) if matches!(source.state, Collected | Empty) => {
                vec![t!("view.waits.query_store.no_waits"), totals]
            }
            Some(source) if let Some(reason) = saved_reason(source) => vec![totals, reason],
            _ => vec![totals],
        },
        Some(WaitCapture::Disabled) if mode == QueryStoreReadMode::ReadCaptureSecondary => {
            vec![totals, t!("common.query_store.primary_configuration")]
        }
        Some(WaitCapture::Disabled) => {
            let sql = "ALTER DATABASE CURRENT SET QUERY_STORE (WAIT_STATS_CAPTURE_MODE = ON);";
            vec![t!("view.waits.query_store.not_capturing"), totals, t!("view.waits.query_store.turn_on", sql = sql)]
        }
        None => {
            let reason =
                options.and_then(saved_reason).unwrap_or_else(|| t!("provider.mssql.query_waits.not_captured"));
            vec![totals, reason]
        }
    }
}
