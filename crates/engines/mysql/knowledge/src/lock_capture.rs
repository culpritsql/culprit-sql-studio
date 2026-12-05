//! Describe the engine's lock recording settings without opening a connection.

use culprit_check_kit::lock_advice::LockHolder;
use culprit_model::format;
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
    // A run worth logging: the bar asked for, else the second the slow-log finding suggests; never a raise.
    let seconds = slower_than.map_or(1.0, |ms| ms / 1_000.0);
    let current = setting("long_query_time").and_then(|s| s.value.trim().parse::<f64>().ok());
    let logging = on("slow_query_log") || on("log_slow_query");
    let mut changes: Vec<(&str, String)> = Vec::new();
    if !logging {
        changes.push(("slow_query_log", "ON".into()));
    }
    if current.is_none_or(|c| c > seconds) {
        changes.push(("long_query_time", format!("{seconds}")));
    }
    let bar = format::digits(format!("{}", current.filter(|c| *c <= seconds).unwrap_or(seconds)));
    let keeps = |logging: &str| {
        let product = profile.product(&server.product);
        let name = product.map_or_else(|| profile.label(), |product| product.label);
        let keeps = t!("support.lock_holder.mysql.keeps", logging = logging, bar = &bar, server = name);
        // MariaDB writing its slow log to a table counts a statement's whole run as its lock time.
        if product.is_some_and(|product| product.slow_log_table_lock_time_counts_run) {
            [keeps, t!("check.config.slow_query_log.fix_cost.mariadb_lock_time")].join(" ")
        } else {
            keeps
        }
    };
    if changes.is_empty() {
        return LockHolder { lead: [t!("support.lock_holder.mysql.look"), keeps("already")].join(" "), sql: None };
    }
    let pairs: Vec<(&str, &str)> = changes.iter().map(|(n, v)| (*n, v.as_str())).collect();
    let change = culprit_check_kit::settings::settings_change(server, &pairs, profile);
    LockHolder {
        lead: [t!("support.lock_holder.logged_instead"), change.how, keeps("then")].join(" "),
        sql: change.sql,
    }
}

pub fn lock_time_counts_the_run<P, C, V, W: culprit_model::waits::RecordedWait, T>(
    settings: &[culprit_model::catalog::Setting],
    q: &culprit_model::workload::QueryStat<P, C, V, W, T>,
    product: Option<&culprit_model::ProductDescriptor>,
) -> bool {
    let setting = |name: &str| {
        settings
            .iter()
            .find(|setting| setting.name.eq_ignore_ascii_case(name))
            .map(|s| s.value.trim().to_ascii_uppercase())
    };
    let slow_log_to_table = setting("log_output").is_some_and(|v| v.contains("TABLE"))
        && ["slow_query_log", "log_slow_query"]
            .iter()
            .any(|n| setting(n).is_some_and(|v| matches!(v.as_str(), "1" | "TRUE" | "ON" | "YES")));
    if !product.is_some_and(|product| product.slow_log_table_lock_time_counts_run) || !slow_log_to_table {
        return false;
    }
    let logged = setting("long_query_time")
        .and_then(|v| v.parse::<f64>().ok())
        .is_some_and(|seconds| q.max_time_ms.unwrap_or(q.mean_time_ms) >= seconds * 1_000.0);
    let examined = q.logical_reads.map(|r| if q.executions > 0.0 { r / q.executions } else { 0.0 }).unwrap_or(0.0);
    logged
        || (q.observed_wait_ms(culprit_model::waits::WaitClass::Lock).unwrap_or(0.0) >= 0.99 * q.total_time_ms
            && examined >= 10_000.0)
}
