//! Shared wait category keys and meanings.

use crate::waits::WaitClass;
use crate::{Profile, t};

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
