//! A replica only observes local reads. The owner declares whether it also misses replayed writes.

use culprit_model::{Capability, MissingCapability, ServerInfo, i18n::MessageValue, message};

/// Withhold index usage and mark the unavailable capability with the recorded replica role.
pub fn withhold_usage(server: &mut ServerInfo, role: &str) {
    server.capabilities.retain(|c| *c != Capability::IndexUsage);
    server.missing.retain(|m| m.capability != Capability::IndexUsage);
    // These are wire values, never localized descriptions.
    let role = match role {
        "standby" => "standby",
        "readable-secondary" => "secondary",
        _ => "replica",
    };
    server.missing.push(
        MissingCapability::new(
            Capability::IndexUsage,
            message!("engine.history.replica.reason", role = MessageValue::keyword(role)),
        )
        .with_fix(message!("engine.history.replica.fix")),
    );
}

/// Replica reads cannot establish index usage across the database. Some replica owners also
/// lack counters for writes that they replay.
pub fn clear_usage_counters<'a, S: 'a>(
    server: &mut ServerInfo,
    role: &str,
    clear_table_writes: bool,
    indexes: impl IntoIterator<Item = &'a mut culprit_model::catalog::IndexStat>,
    tables: impl IntoIterator<Item = &'a mut culprit_model::catalog::TableStat<S>>,
) {
    withhold_usage(server, role);
    for i in indexes {
        (i.reads, i.writes, i.seeks, i.scans, i.lookups, i.last_read) = (None, None, None, None, None, None);
    }
    for t in tables {
        (t.seq_scans, t.seq_rows_read, t.index_scans) = (None, None, None);
        if clear_table_writes {
            (t.inserts, t.updates, t.deletes, t.modifications_since_analyze) = (None, None, None, None);
        }
    }
}
