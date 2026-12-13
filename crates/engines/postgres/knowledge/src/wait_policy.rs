//! Native wait evidence and the caveats attached to a wait report.
use culprit_check_kit::recorded_waits::IntervalHistoryPolicy;
use culprit_check_kit::wait_policy::{MissingWaitEvidence, WaitPolicy, WaitReportInput};
use culprit_model::t;
use culprit_protocol::wait_semantics::WaitRules;

pub static WAITS: WaitPolicy = WaitPolicy {
    rules: WaitRules {
        client_output: Some("Client: ClientWrite"),
        mechanism_for: |_| None,
        class_for: crate::family::activity::wait_class,
        commit_stage_for: crate::commit_evidence::wait_stage,
        commit_counter_for: crate::commit_evidence::counter_kind,
    },
    missing: MissingWaitEvidence::SampledSessions,
    history: IntervalHistoryPolicy::NONE,
    local_words: None,
    display_labels: &[
        culprit_model::catalog_key!("provider.postgres.wait.data_files"),
        culprit_model::catalog_key!("provider.postgres.wait.running"),
    ],
    report_notes,
};

fn report_notes(input: WaitReportInput<'_>) -> Vec<String> {
    let mut notes = vec![t!("view.waits.note.postgres", now = t!("core.dashboard.tile.now"))];
    if needs_io_timing(&input) {
        let profile = &culprit_postgres_portable::PROFILE;
        let change = culprit_check_kit::settings::setting_change(
            input.server,
            "track_io_timing",
            &profile.setting_on(),
            profile,
        );
        let sql = change.sql.as_ref().and_then(|sql| {
            culprit_model::present_advice(
                sql,
                culprit_model::AdviceDisclosure::Redacted,
                profile.dialect(),
                profile.grammar(),
            )
            .ok()
        });
        notes.push(match sql {
            Some(sql) => t!("view.waits.note.track_io_timing_sql", how = &change.how, sql = sql.replace('\n', " ")),
            None => t!("view.waits.note.track_io_timing", how = &change.how),
        });
    }
    notes
}

fn needs_io_timing(input: &WaitReportInput<'_>) -> bool {
    use culprit_model::waits::WaitClass;
    match input.setting("track_io_timing") {
        Some(setting) => setting.is_off(),
        None => !input
            .waits
            .iter()
            .any(|wait| WaitClass::classify(&wait.category) == WaitClass::Io && wait.measured_wait_ms().is_some()),
    }
}
