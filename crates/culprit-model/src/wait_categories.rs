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

impl crate::waits::WaitSample<crate::waits::NamedWait> {
    pub fn categories_in<'a>(&'a self, profile: &'a Profile) -> impl Iterator<Item = WaitSampleCategory<'a>> {
        self.categories.iter().map(move |category| {
            let duration_ms = category.measured_wait_ms();
            WaitSampleCategory {
                label: category_info_in(WaitClass::classify(&category.category), profile).0,
                duration_ms,
                share: duration_ms.map(|duration| if self.total_ms > 0.0 { duration / self.total_ms } else { 0.0 }),
                top_wait: category.wait_type.as_deref(),
            }
        })
    }
}

pub fn category_info_in(class: WaitClass, profile: &Profile) -> (String, String) {
    let name = profile.label();
    let (label, meaning) = match class {
        WaitClass::Rpc => (t!("core.waits.category.rpc.label"), t!("core.waits.category.rpc.meaning")),
        WaitClass::Storage => (t!("core.waits.category.storage.label"), t!("core.waits.category.storage.meaning")),
        WaitClass::Cpu => (t!("core.waits.category.cpu.label"), t!("core.waits.category.cpu.meaning")),
        WaitClass::Workers => (t!("core.waits.category.workers.label"), t!("core.waits.category.workers.meaning")),
        WaitClass::Io => (t!("core.waits.category.io.label"), t!("core.waits.category.io.meaning")),
        WaitClass::Rows => (t!("core.waits.category.rows.label"), t!("core.waits.category.rows.meaning")),
        WaitClass::Lock => (t!("core.waits.category.lock.label"), t!("core.waits.category.lock.meaning")),
        WaitClass::Latch => (t!("core.waits.category.latch.label"), t!("core.waits.category.latch.meaning")),
        WaitClass::Log => (t!("core.waits.category.log.label"), profile.wait_log_category_meaning()),
        WaitClass::LogGovernance => {
            (t!("core.waits.category.log_governance.label"), t!("core.waits.category.log_governance.meaning"))
        }
        WaitClass::Network => {
            (t!("core.waits.category.network.label"), t!("core.waits.category.network.meaning", engine = name))
        }
        WaitClass::Parallelism => {
            (t!("core.waits.category.parallelism.label"), t!("core.waits.category.parallelism.meaning"))
        }
        WaitClass::Memory => (t!("core.waits.category.memory.label"), t!("core.waits.category.memory.meaning")),
        WaitClass::Compilation => {
            (t!("core.waits.category.compilation.label"), t!("core.waits.category.compilation.meaning"))
        }
        WaitClass::Other => {
            (t!("core.waits.category.other.label"), t!("core.waits.category.other.meaning", engine = name))
        }
    };
    let meaning = profile.unavailable_wait_categories().unwrap_or(meaning);
    (label, meaning)
}

pub fn category_gist_in(class: WaitClass, profile: &Profile) -> String {
    if let Some(reason) = profile.unavailable_wait_categories() {
        return reason;
    }
    match class {
        WaitClass::Rpc => t!("core.waits.category.rpc.gist"),
        WaitClass::Storage => t!("core.waits.category.storage.gist"),
        WaitClass::Cpu => t!("core.waits.category.cpu.gist"),
        WaitClass::Workers => t!("core.waits.category.workers.gist"),
        WaitClass::Io => t!("core.waits.category.io.gist"),
        WaitClass::Rows => t!("core.waits.category.rows.gist"),
        WaitClass::Lock => t!("core.waits.category.lock.gist"),
        WaitClass::Latch => t!("core.waits.category.latch.gist"),
        WaitClass::Log => profile.wait_log_category_gist(),
        WaitClass::LogGovernance => t!("core.waits.category.log_governance.gist"),
        WaitClass::Network => t!("core.waits.category.network.gist", engine = profile.label()),
        WaitClass::Parallelism => t!("core.waits.category.parallelism.gist"),
        WaitClass::Memory => t!("core.waits.category.memory.gist"),
        WaitClass::Compilation => t!("core.waits.category.compilation.gist"),
        // Its meaning is one sentence already.
        WaitClass::Other => category_info_in(class, profile).1,
    }
}

/// Fold an engine category name into the shared wait classes.
pub fn category_class(category: &str) -> WaitClass {
    WaitClass::classify(category)
}

/// Known analytical wait classes, without treating an unrecognized native label as a proven Other measurement.
pub fn known_category_class(category: &str) -> Option<WaitClass> {
    WaitClass::from_label(category)
}

#[cfg(test)]
mod tests {
    use super::category_class;
    use crate::resources::{Signal, SignalStatus, SignalUnit};
    use crate::waits::{SignalScope, WaitClass};

    #[test]
    fn signals_grade_both_directions() {
        let high = Signal::new("compiles-per-batch", "Compiles", 31.0, SignalUnit::Percent, SignalScope::SinceStartup)
            .graded("under 10% is healthy".into(), 10.0, 25.0, true);
        assert_eq!(high.status, SignalStatus::Bad);
        let hit = Signal::new("cache-hit", "Cache hits", 99.5, SignalUnit::Percent, SignalScope::SinceStartup).graded(
            "above 99% is healthy".into(),
            99.0,
            95.0,
            false,
        );
        assert_eq!(hit.status, SignalStatus::Good);
        let low = Signal { value: 97.0, ..hit.clone() }.graded("above 99% is healthy".into(), 99.0, 95.0, false);
        assert_eq!(low.status, SignalStatus::Watch);
    }

    #[test]
    fn category_names_share_keys() {
        assert_eq!(category_class("Network"), WaitClass::Network);
        assert_eq!(category_class("Tran Log IO"), WaitClass::Log);
        assert_eq!(category_class("Log Rate Governor"), WaitClass::LogGovernance);
        assert_eq!(category_class("Log Governance"), WaitClass::LogGovernance);
        assert_eq!(category_class("LWLock"), WaitClass::Latch);
        assert_eq!(category_class("Table IO"), WaitClass::Rows);
        assert_eq!(category_class("Idle"), WaitClass::Other);
    }
}
