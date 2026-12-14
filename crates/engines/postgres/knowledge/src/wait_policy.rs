//! Native wait evidence and the caveats attached to a wait report.
use culprit_check_kit::recorded_waits::IntervalHistoryPolicy;
use culprit_check_kit::wait_policy::{DashboardWaitPolicy, WaitPolicy, WaitReportInput};
use culprit_model::{
    Profile, ServerInfo,
    catalog::Setting,
    reports::dashboard::{Tile, TileKey, TileStatus},
    t,
};

use crate::settings::{IO_TIMING, io_timing_disabled, timing_change};
use culprit_protocol::wait_semantics::WaitRules;

pub static RULES: WaitRules = WaitRules {
    client_output: Some("Client: ClientWrite"),
    mechanism_for: |_| None,
    class_for: crate::family::activity::wait_class,
    commit_stage_for: crate::commit_evidence::wait_stage,
    commit_counter_for: crate::commit_evidence::counter_kind,
};

pub static WAITS: WaitPolicy = WaitPolicy {
    dashboard: DashboardWaitPolicy::SampledSessions { timing_disabled: io_timing_disabled, missing: missing_tile },
    history: IntervalHistoryPolicy::NONE,
    local_words: None,
    display_labels: &[
        culprit_model::catalog_key!("provider.postgres.wait.data_files"),
        culprit_model::catalog_key!("provider.postgres.wait.running"),
    ],
    report_notes,
};

fn missing_tile(server: &ServerInfo, profile: &Profile, settings: &[Setting]) -> Tile {
    let mut tile = Tile::new(TileKey::Waits, TileStatus::Unavailable, t!("view.dashboard.waits.postgres"));
    if io_timing_disabled(settings) {
        let change = timing_change(server, profile);
        tile.detail = Some([t!("view.dashboard.waits.postgres_io_timing"), change.how].join(" "));
        tile.fix_sql = change.sql.map(culprit_model::SuggestedSql::advice);
    } else {
        tile.detail = Some(t!("view.dashboard.waits.postgres_sample"));
    }
    tile
}

fn report_notes(input: WaitReportInput<'_>) -> Vec<String> {
    let mut notes = vec![t!("view.waits.note.postgres", now = t!("core.dashboard.tile.now"))];
    if io_timing_disabled(input.settings) {
        let profile = &culprit_postgres_portable::PROFILE;
        let change = timing_change(input.server, profile);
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
    } else if timing_unobserved(&input) {
        // An absent setting can explain a measurement gap, but cannot justify a global change.
        notes.push(t!("view.dashboard.storage.postgres_untimed"));
    }
    notes
}

fn timing_unobserved(input: &WaitReportInput<'_>) -> bool {
    use culprit_model::waits::WaitClass;
    input.setting(IO_TIMING).is_none()
        && !input
            .waits
            .iter()
            .any(|wait| WaitClass::classify(&wait.category) == WaitClass::Io && wait.measured_wait_ms().is_some())
}
