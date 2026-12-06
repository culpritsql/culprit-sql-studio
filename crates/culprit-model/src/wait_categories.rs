//! Shared wait category keys, meanings, and live sample presentation.

use crate::waits::WaitClass;
use crate::{Profile, t};

/// A live category's label and measured share. An untimed row retains its native wait name.
pub struct WaitSampleCategory<'a> {
    pub label: String,
    pub duration_ms: Option<f64>,
    pub share: Option<f64>,
    pub top_wait: Option<&'a str>,
}

pub fn category_info_in(key: &str, profile: &Profile) -> (String, String) {
    let name = profile.label();
    let (label, meaning) = match key {
        "rpc" => (t!("core.waits.category.rpc.label"), t!("core.waits.category.rpc.meaning")),
        "storage" => (t!("core.waits.category.storage.label"), t!("core.waits.category.storage.meaning")),
        "cpu" => (t!("core.waits.category.cpu.label"), t!("core.waits.category.cpu.meaning")),
        "workers" => (t!("core.waits.category.workers.label"), t!("core.waits.category.workers.meaning")),
        "io" => (t!("core.waits.category.io.label"), t!("core.waits.category.io.meaning")),
        "rows" => (t!("core.waits.category.rows.label"), t!("core.waits.category.rows.meaning")),
        "lock" => (t!("core.waits.category.lock.label"), t!("core.waits.category.lock.meaning")),
        "latch" => (t!("core.waits.category.latch.label"), t!("core.waits.category.latch.meaning")),
        "log" => (t!("core.waits.category.log.label"), profile.wait_log_category_meaning()),
        "log-governance" => {
            (t!("core.waits.category.log_governance.label"), t!("core.waits.category.log_governance.meaning"))
        }
        "network" => {
            (t!("core.waits.category.network.label"), t!("core.waits.category.network.meaning", engine = name))
        }
        "parallelism" => (t!("core.waits.category.parallelism.label"), t!("core.waits.category.parallelism.meaning")),
        "memory" => (t!("core.waits.category.memory.label"), t!("core.waits.category.memory.meaning")),
        "compilation" => (t!("core.waits.category.compilation.label"), t!("core.waits.category.compilation.meaning")),
        _ => (t!("core.waits.category.other.label"), t!("core.waits.category.other.meaning", engine = name)),
    };
    let meaning = profile.unavailable_wait_categories().map(|reason| crate::i18n::t(reason, &[])).unwrap_or(meaning);
    (label, meaning)
}

pub fn category_gist_in(key: &str, profile: &Profile) -> String {
    if let Some(reason) = profile.unavailable_wait_categories() {
        return crate::i18n::t(reason, &[]);
    }
    match key {
        "rpc" => t!("core.waits.category.rpc.gist"),
        "storage" => t!("core.waits.category.storage.gist"),
        "cpu" => t!("core.waits.category.cpu.gist"),
        "workers" => t!("core.waits.category.workers.gist"),
        "io" => t!("core.waits.category.io.gist"),
        "rows" => t!("core.waits.category.rows.gist"),
        "lock" => t!("core.waits.category.lock.gist"),
        "latch" => t!("core.waits.category.latch.gist"),
        "log" => profile.wait_log_category_gist(),
        "log-governance" => t!("core.waits.category.log_governance.gist"),
        "network" => t!("core.waits.category.network.gist", engine = profile.label()),
        "parallelism" => t!("core.waits.category.parallelism.gist"),
        "memory" => t!("core.waits.category.memory.gist"),
        "compilation" => t!("core.waits.category.compilation.gist"),
        // Its meaning is one sentence already.
        _ => category_info_in(key, profile).1,
    }
}

/// Fold an engine category name into the shared keys.
pub fn category_key(category: &str) -> &'static str {
    known_category_key(category).unwrap_or("other")
}

/// Known analytical names, without treating an unrecognized native label as a proven Other measurement.
pub fn known_category_key(category: &str) -> Option<&'static str> {
    let class = match category.to_ascii_lowercase().as_str() {
        "cpu" | "running" => WaitClass::Cpu,
        "workers" | "worker thread" => WaitClass::Workers,
        "rpc" => WaitClass::Rpc,
        "storage" => WaitClass::Storage,
        "io" | "buffer io" | "other disk io" | "disk" => WaitClass::Io,
        "rows" | "table io" => WaitClass::Rows,
        "lock" => WaitClass::Lock,
        "latch" | "buffer latch" | "lwlock" | "bufferpin" => WaitClass::Latch,
        "log" | "tran log io" | "wal" => WaitClass::Log,
        "log-governance" | "log governance" | "log rate governor" => WaitClass::LogGovernance,
        "network" | "network io" | "client" => WaitClass::Network,
        "parallelism" => WaitClass::Parallelism,
        "memory" => WaitClass::Memory,
        "compilation" => WaitClass::Compilation,
        "other" => WaitClass::Other,
        _ => return None,
    };
    Some(class.key())
}

#[cfg(test)]
mod tests {
    use super::category_key;
    use crate::resources::{Signal, SignalStatus, SignalUnit};
    use crate::waits::SignalScope;

    #[test]
    fn signals_grade_both_directions() {
        let high = Signal::new("compiles-per-batch", "Compiles", 31.0, SignalUnit::Percent, SignalScope::SinceStartup)
            .graded("under 10% is healthy", 10.0, 25.0, true);
        assert_eq!(high.status, SignalStatus::Bad);
        let hit = Signal::new("cache-hit", "Cache hits", 99.5, SignalUnit::Percent, SignalScope::SinceStartup).graded(
            "above 99% is healthy",
            99.0,
            95.0,
            false,
        );
        assert_eq!(hit.status, SignalStatus::Good);
        let low = Signal { value: 97.0, ..hit.clone() }.graded("above 99% is healthy", 99.0, 95.0, false);
        assert_eq!(low.status, SignalStatus::Watch);
    }

    #[test]
    fn category_names_share_keys() {
        assert_eq!(category_key("Network"), "network");
        assert_eq!(category_key("Tran Log IO"), "log");
        assert_eq!(category_key("Log Rate Governor"), "log-governance");
        assert_eq!(category_key("Log Governance"), "log-governance");
        assert_eq!(category_key("LWLock"), "latch");
        assert_eq!(category_key("Table IO"), "rows");
        assert_eq!(category_key("Idle"), "other");
    }
}
