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
pub fn clear_usage_counters<'a>(
    server: &mut ServerInfo,
    role: &str,
    clear_table_writes: bool,
    indexes: impl IntoIterator<Item = &'a mut culprit_model::catalog::IndexStat>,
    tables: impl IntoIterator<Item = &'a mut culprit_model::catalog::TableStat>,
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

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_check_kit::test_support::ScanFixture;

    /// What a replica counted is only its own share of the reads, and maybe none of the writes.
    #[test]
    fn a_replica_says_nothing_about_index_usage() {
        let cleared = |clear_table_writes| {
            let fixture = ScanFixture::healthy()
                .table("orders", |table| table.inserts = Some(5.0))
                .index("orders", "ix", &["day"], |_| {})
                .admit();
            let mut fields = fixture.base().fields().clone();
            clear_usage_counters(
                &mut fields.server,
                "standby",
                clear_table_writes,
                &mut fields.indexes,
                &mut fields.tables,
            );
            fields
        };
        let kept = cleared(false);
        assert!(!kept.server.capabilities.contains(&Capability::IndexUsage));
        assert!(kept.server.capabilities.contains(&Capability::TableStats));
        assert_eq!(kept.server.missing.iter().filter(|gap| gap.capability == Capability::IndexUsage).count(), 1);
        assert_eq!((kept.indexes[0].reads, kept.tables[0].seq_scans), (None, None));
        assert_eq!(kept.tables[0].inserts, Some(5.0));
        assert_eq!(cleared(true).tables[0].inserts, None);
    }
}
