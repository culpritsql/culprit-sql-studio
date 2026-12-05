//! Native advice for the file database. The host supplies the admitted name and binds the advice.
use culprit_model::{ServerInfo, key, t};

pub const REPLICATION_EMPTY: &str = key!("view.dashboard.replication.none_sqlite");
pub const WAIT_UNAVAILABLE: &str = key!("view.dashboard.waits.sqlite");
pub const SKIP_UNDEFINED_SECONDARY_INDEX_DDL: bool = true;

pub enum ExistingIndexChange {
    Separate { reason: String },
    Restore { sql: String, summary: String },
}

pub fn existing_index_change(
    server: &ServerInfo,
    disabled: bool,
    name: &str,
    qualified: impl FnOnce() -> String,
) -> ExistingIndexChange {
    if disabled {
        ExistingIndexChange::Restore {
            sql: format!("REINDEX {};", qualified()),
            summary: t!("common.bring_back.sqlite", index = name),
        }
    } else {
        ExistingIndexChange::Separate {
            reason: t!(
                "common.widen_index.no_include",
                engine = culprit_sqlite_portable::PROFILE.server_policy(server).name()
            ),
        }
    }
}
