//! How to see whether somebody builds an index, and what to look at before an invalid one is dropped.

use culprit_model::{
    IndexStep, ServerPolicyInput, format,
    i18n::{Message, MessageValue},
    message, version_at_least,
};

/// The first release that lists its running builds.
pub const LISTS_BUILDS: u32 = 12;

/// The sessions that build something, and the locks that name the table. The server hides the table of a build from a
/// login without `pg_read_all_stats`, but neither the session nor its locks. An older server lists no builds: there, a
/// session with such a lock can be one.
pub fn builders(lists_builds: bool) -> (&'static str, &'static str) {
    if lists_builds {
        ("pg_stat_progress_create_index", "'ShareUpdateExclusiveLock', 'ShareLock'")
    } else {
        ("pg_stat_activity", "'ShareUpdateExclusiveLock'")
    }
}

/// A `CREATE INDEX` without `CONCURRENTLY` is listed when it ends. An invalid index can get a new build at any time.
pub fn before_an_index_change(server: ServerPolicyInput<'_>, step: IndexStep<'_>) -> Option<Message> {
    let lists_builds = version_at_least(server.version, [LISTS_BUILDS, 0, 0]);
    Some(match step {
        IndexStep::Create if lists_builds => {
            message!("core.engines.postgres.look_before_a_create", sql = RUNNING_BUILDS)
        }
        IndexStep::DropInvalid { indexes, read_at } => message!(
            "core.engines.postgres.look_for_a_build",
            n = indexes.len(),
            indexes = MessageValue::list(indexes),
            at = format::short_when_value(read_at),
            sql = look_sql(lists_builds)
        ),
        // A second rebuild waits for the first one.
        IndexStep::Create | IndexStep::Rebuild | IndexStep::Change { .. } => return None,
    })
}

/// The locks name the table to a login for which the server hides the table of a build.
const RUNNING_BUILDS: &str = "SELECT p.pid, l.relation::regclass AS locked, l.mode FROM pg_stat_progress_create_index p \
JOIN pg_locks l ON l.pid = p.pid AND l.database = p.datid WHERE l.relation IS NOT NULL;";

/// Every invalid index of the database, with the locks that the sessions which build something hold on its table. Any
/// login may ask. It names no index, so that a shared copy, which hides literals, shows it as it is.
fn look_sql(lists_builds: bool) -> String {
    let (view, _) = builders(lists_builds);
    format!(
        "SELECT x.indexrelid::regclass AS invalid_index, x.indrelid::regclass AS on_table, \
         (SELECT array_agg(DISTINCT l.mode) FROM {view} p JOIN pg_locks l ON l.pid = p.pid AND l.database = p.datid \
         WHERE l.relation = x.indrelid \
         OR l.relation IN (SELECT part.inhrelid FROM pg_inherits part WHERE part.inhparent = x.indrelid)) AS build_locks \
         FROM pg_index x WHERE NOT (x.indisvalid AND x.indisready);"
    )
}

#[cfg(test)]
mod tests;
