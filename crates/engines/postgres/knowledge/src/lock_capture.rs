//! Describe the engine's lock recording settings without opening a connection.

use culprit_check_kit::lock_advice::LockHolder;
use culprit_model::{Profile, ServerInfo, catalog::Setting, t};

pub fn log_next_waits(
    server: &ServerInfo,
    settings: &[Setting],
    slower_than: Option<f64>,
    profile: &Profile,
) -> LockHolder {
    let setting = |name: &str| settings.iter().find(|setting| setting.name.eq_ignore_ascii_case(name));
    let on = |name: &str| {
        setting(name).is_some_and(|setting| {
            matches!(setting.value.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on" | "yes")
        })
    };
    let deadlock = match setting("deadlock_timeout").map(|s| s.value.trim().to_string()) {
        Some(v) if v.parse::<f64>().is_ok() => t!("common.duration.ms", n = v),
        Some(v) => v,
        None => t!("support.lock_holder.postgres.deadlock_default"),
    };
    // A value for the setting, as PostgreSQL reads it (never translated): "2.5s", "800ms".
    let threshold = slower_than.map(|ms| if ms >= 1_000.0 { format!("{}s", ms / 1_000.0) } else { format!("{ms}ms") });
    let mut changes: Vec<(&str, &str)> = Vec::new();
    let already = on("log_lock_waits");
    if !already {
        changes.push(("log_lock_waits", "on"));
    }
    if let Some(t) = threshold.as_deref() {
        changes.push(("log_min_duration_statement", t));
    }
    if changes.is_empty() {
        return LockHolder { lead: t!("support.lock_holder.postgres.on_already", deadlock = deadlock), sql: None };
    }
    let on = if already { "yes" } else { "no" };
    let logs = match threshold.as_deref() {
        Some(threshold) => {
            t!("support.lock_holder.postgres.logs_slow", on = on, deadlock = deadlock, threshold = threshold)
        }
        None => t!("support.lock_holder.postgres.logs", on = on, deadlock = deadlock),
    };
    let change = culprit_check_kit::settings::settings_change(server, &changes, profile);
    let lead = [t!("support.lock_holder.logged_instead"), change.how, logs].join(" ");
    LockHolder { lead, sql: change.sql }
}
