//! Scan sources come from the engine’s knowledge declarations.

pub use culprit_mysql_knowledge::reads::sources::{
    ALL, CLUSTER_HEALTH, COLUMNS, CONNECTIONS, CURRENT_REQUEST_WORK, FILE_LATENCY, FOREIGN_KEYS, GALERA, GLOBAL_STATUS,
    GROUP_REPLICATION, HISTOGRAMS, INDEXES, LIVE_LOCKS, METADATA_LOCKS, MISC, NATIVE_FAILURES, OPEN_TRANSACTIONS,
    QUERY_ERRORS, REDO_PRESSURE, REPLICATION, SCHEDULED_EVENTS, SEQUENCE_CAPACITY, SERVER_VARIABLES, SESSION_MEMORY,
    SETTINGS, SIGNAL_READS, SIGNALS, STATEMENTS, TABLES, WAITS,
};

#[cfg(test)]
mod archive_sources_tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn archive_sources_match_provider_coverage() {
        let roster = culprit_portable_roster::builtin_roster();
        let owner = roster.require(&culprit_core::engine_ids::MYSQL).unwrap();
        let declared =
            culprit_core::native_spec(owner).archive_placeholder_sources().iter().copied().collect::<BTreeSet<_>>();
        let mut expected = ALL.iter().map(|source| source.name).collect::<BTreeSet<_>>();
        // Galera keeps coverage in its own retained report.
        let dedicated = [GALERA.name];
        expected.retain(|source| !dedicated.contains(source));
        expected.extend(culprit_core::source_id::ARCHIVE_FRAMEWORK_SOURCES);
        assert_eq!(declared, expected);
    }
}
