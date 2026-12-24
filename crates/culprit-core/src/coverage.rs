//! What a scan could read. A provider reads from sources: Query Store, the index usage view, pg_stat_statements,
//! performance_schema digests, the catalog… Each source either delivers a capability or doesn't, and one that fails
//! becomes a note and a locked capability with the reason and the fix, never a failed scan. Every provider keeps that
//! account with a [`Coverage`], so "what this login can see" means the same thing on every engine and checks that need
//! a missing capability are listed as locked instead of running on missing data.

use culprit_model::SourceId;
use culprit_model::coverage::{CollectorNote, Coverage, SourceOutcome, SourceState};
#[cfg(test)]
use culprit_model::error::Error;

/// The names coverage is recorded under. Each engine declares its own beside its reads, so a new source isn't added here.
pub mod source_id {
    pub use culprit_model::coverage::sources::{
        CONSTRAINTS, NATIVE_FAILURES, OPEN_TRANSACTIONS, REPLICATION, SEQUENCE_CAPACITY, WAITS,
    };
    pub use culprit_protocol::scan_sources::ARCHIVE_FRAMEWORK_SOURCES;
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::LazyLock;

    /// Every name that a built-in engine declares or that the host records itself, sorted. Only these stay readable in
    /// a shared report.
    pub static ALL: LazyLock<BTreeSet<&'static str>> = LazyLock::new(|| {
        let host = ARCHIVE_FRAMEWORK_SOURCES.into_iter().chain([culprit_model::posture::POSTURE_SOURCE]);
        <dyn crate::NativeScan>::every_engine().flat_map(|sources| sources.names()).chain(host).collect()
    });

    pub const DOCDB_INDEX_USAGE: &str = culprit_yugabyte_knowledge::scan_sources::INDEX_USAGE.name;
    pub const DOCDB_PLAN_HISTORY: &str = culprit_yugabyte_knowledge::scan_sources::PLAN_HISTORY.name;
    pub const DOCDB_ACTIVITY_HISTORY: &str = culprit_yugabyte_knowledge::scan_sources::ACTIVITY_HISTORY.name;
    pub const DOCDB_TERMINATIONS: &str = culprit_yugabyte_knowledge::scan_sources::TERMINATIONS.name;
    pub const DOCDB_NODE_RESOURCES: &str = culprit_yugabyte_knowledge::scan_sources::NODE_RESOURCES.name;
    pub const QUERY_STORE: &str = culprit_mssql::read_sources::query_store::QUERY_STORE.id;
    pub const PLAN_CACHE: &str = culprit_mssql::read_sources::query_store::PLAN_CACHE.id;
    pub const QUERY_LOG: &str = culprit_model::Source::QUERY_LOG.name;
    pub const QUERY_COMPILATION: &str = culprit_mssql::read_sources::query_store::QUERY_COMPILATION.id;
    pub const PLAN_CACHE_USE: &str = culprit_mssql::read_sources::query_store::PLAN_CACHE_USE.id;
    pub const MISSING_INDEXES: &str = culprit_mssql::read_sources::catalog::MISSING_INDEXES.id;
    pub const INSTANCE_RESOURCES: &str = culprit_mssql::read_sources::resources::INSTANCE_RESOURCES.id;
    pub const DATABASE_SETTINGS: &str = culprit_mssql::read_sources::catalog::DATABASE_SETTINGS.id;
    pub const SCOPED_SETTINGS: &str = culprit_mssql::read_sources::catalog::SCOPED_SETTINGS.id;
    pub const SERVER_SETTINGS: &str = culprit_mssql::read_sources::catalog::SERVER_SETTINGS.id;
    pub const QUERY_STORE_SETTINGS: &str = culprit_mssql::read_sources::query_store::QUERY_STORE_SETTINGS.id;
    pub const GLOBAL_STATUS: &str = culprit_mysql_knowledge::reads::sources::GLOBAL_STATUS.name;
    pub const PROCESSOR_TOPOLOGY: &str = culprit_mssql::resources::processor::PROCESSOR_TOPOLOGY_SOURCE;
    pub const CONFIGURED_LOG_RATES: &str = culprit_mssql::read_sources::resources::CONFIGURED_LOG_RATES.id;
    pub const MEMORY_CLERKS: &str = culprit_mssql::read_sources::resources::MEMORY_CLERKS.id;
    pub const TEMPDB_METADATA_MEMORY: &str = culprit_mssql::read_sources::resources::TEMPDB_METADATA_MEMORY.id;
    pub const MEMORY_FAILURES: &str = culprit_mssql::read_sources::resources::MEMORY_FAILURES.id;
    pub const SCHEDULERS: &str = culprit_mssql::read_sources::resources::SCHEDULERS.id;
    pub const SHARED_MEMORY_ALLOCATIONS: &str = culprit_postgres_knowledge::scan::SHARED_MEMORY_ALLOCATIONS;
    pub const SHARED_RESOURCE_DETAILS: &str = culprit_model::Source::SHARED_RESOURCE_DETAILS.name;
    pub const CURRENT_REQUEST_MEMORY: &str = culprit_model::Source::CURRENT_REQUEST_MEMORY.name;
    pub const MSSQL_CURRENT_REQUEST_WORK: &str = culprit_mssql::read_sources::activity::MSSQL_CURRENT_REQUEST_WORK.id;
    pub const CURRENT_EXECUTION_PROFILE: &str =
        culprit_mssql::request_work::execution_profile::CURRENT_EXECUTION_PROFILE_SOURCE;
    pub const SESSION_MEMORY: &str = culprit_mysql_knowledge::reads::sources::SESSION_MEMORY.name;
    pub const PAGE_WAIT_TARGETS: &str = culprit_mssql::read_sources::activity::PAGE_WAIT_TARGETS.id;
    pub const TASK_SPACE: &str = culprit_mssql::read_sources::activity::TASK_SPACE.id;
    pub const PERFORMANCE_COUNTERS: &str = culprit_mssql::read_sources::resources::PERFORMANCE_COUNTERS.id;
    pub const DATABASE_STATS: &str = culprit_postgres_knowledge::scan_sources::DATABASE_STATS.name;
    pub const RESOURCES: &str = culprit_mssql::read_sources::resources::RESOURCES.id;
    pub const POOL_RESOURCES: &str = culprit_mssql::read_sources::resources::POOL_RESOURCES.id;
    pub const CLEANUP_SLOTS: &str = culprit_postgres_knowledge::scan_sources::CLEANUP_SLOTS.name;
    pub const PENDING_GRANTS: &str = culprit_mssql::read_sources::activity::PENDING_GRANTS.id;
    pub const WORKER_QUEUE: &str = culprit_mssql::read_sources::activity::WORKER_QUEUE.id;
    pub const COMPILATION_GATEWAYS: &str = culprit_mssql::read_sources::query_store::COMPILATION_GATEWAYS.id;
    pub const VERSION_STORE: &str = culprit_mssql::read_sources::resources::VERSION_STORE.id;
    pub const PERSISTENT_VERSION_STORE: &str = culprit_mssql::read_sources::resources::PERSISTENT_VERSION_STORE.id;
    pub const TUNING_RECOMMENDATIONS: &str = culprit_mssql::read_sources::query_store::TUNING_RECOMMENDATIONS.id;
    pub const FORCED_PLANS: &str = culprit_mssql::read_sources::query_store::FORCED_PLANS.id;
    pub const QUERY_HINTS: &str = culprit_mssql::read_sources::query_store::QUERY_HINTS.id;
    pub const GRANTS: &str = culprit_mssql::read_sources::activity::STATEMENT_GRANTS.id;
    pub const FILE_LATENCY: &str = culprit_mssql::read_sources::resources::FILE_LATENCY.id;
    pub const SESSIONS: &str = culprit_protocol::activity::ACTIVITY_SESSIONS_SOURCE;
    pub const CONNECTIONS: &str = culprit_mysql_knowledge::reads::sources::CONNECTIONS.name;
    pub const LOGINS: &str = culprit_mssql::read_sources::resources::LOGINS.id;
    pub const MSSQL_AVAILABILITY_GROUP_STATE: &str =
        culprit_mssql::read_sources::replication::AVAILABILITY_GROUP_STATE.id;
    pub const MSSQL_GEO_REPLICATION_LINKS: &str = culprit_mssql::read_sources::replication::GEO_REPLICATION_LINKS.id;
    pub const SIGNALS: &str = culprit_mysql_knowledge::reads::sources::SIGNALS.name;
    pub const LOG_CAPACITY: &str = culprit_mssql::pressure_checks::allocation::LOG_CAPACITY_SOURCE;
    pub const FILE_CAPACITY: &str = culprit_mssql::pressure_checks::allocation::FILE_CAPACITY_SOURCE;
    pub const TEMP_CAPACITY: &str = culprit_mssql::read_sources::resources::TEMP_CAPACITY.id;
    pub const SUSPECT_PAGES: &str = culprit_mssql::suspect_pages::SOURCE;
    pub const MULTIXACTS: &str = culprit_postgres_knowledge::scan_sources::MULTIXACTS.name;
    pub const STANDBY_CONFLICTS: &str = culprit_postgres_knowledge::scan_sources::STANDBY_CONFLICTS.name;
    pub const CHECKSUM_FAILURES: &str = culprit_postgres_knowledge::scan_sources::CHECKSUM_FAILURES.name;
    pub const CLUSTER_HEALTH: &str = culprit_mysql_knowledge::reads::sources::CLUSTER_HEALTH.name;

    /// The names the app's own code reads, written to `app/src/gen/source-ids.json`.
    pub fn exported_catalog() -> BTreeMap<&'static str, &'static str> {
        use culprit_model::coverage::sources::{FOREIGN_KEYS, INDEXES, TABLES};
        use culprit_mssql::{
            catalog::database_properties, operations::cdc, operations::change_feed, plan_capture::cache,
            read_sources::agent_jobs, resources::numa_nodes,
        };
        use culprit_postgres_knowledge::timescale::jobs::evidence as timescale;
        BTreeMap::from([
            ("COMPILATION_GATEWAYS", COMPILATION_GATEWAYS),
            ("CURRENT_REQUEST_MEMORY", CURRENT_REQUEST_MEMORY),
            ("DATABASE_PROPERTIES", database_properties::DATABASE_PROPERTIES_SOURCE),
            ("FILE_CAPACITY", FILE_CAPACITY),
            ("FOREIGN_KEYS", FOREIGN_KEYS),
            ("GRANTS", GRANTS),
            ("INDEXES", INDEXES),
            ("INSTANCE_RESOURCES", INSTANCE_RESOURCES),
            ("MEMORY_FAILURES", MEMORY_FAILURES),
            ("MSSQL_AGENT_CONTEXT", agent_jobs::CONTEXT.id),
            ("MSSQL_AGENT_HISTORY", agent_jobs::HISTORY.id),
            ("MSSQL_AGENT_JOBS", agent_jobs::JOBS.id),
            ("MSSQL_AGENT_STEPS", agent_jobs::STEPS.id),
            ("MSSQL_CDC_ERRORS", cdc::MSSQL_CDC_ERRORS_SOURCE),
            ("MSSQL_CDC_SCANS", cdc::MSSQL_CDC_SCANS_SOURCE),
            ("MSSQL_CDC_STATUS", cdc::MSSQL_CDC_STATUS_SOURCE),
            ("MSSQL_CHANGE_FEED_ERRORS", change_feed::MSSQL_CHANGE_FEED_ERRORS_SOURCE),
            ("MSSQL_CHANGE_FEED_SCANS", change_feed::MSSQL_CHANGE_FEED_SCANS_SOURCE),
            ("MSSQL_CHANGE_FEED_STATUS", change_feed::MSSQL_CHANGE_FEED_STATUS_SOURCE),
            ("MSSQL_CPU_NODES", numa_nodes::MSSQL_CPU_NODES_SOURCE),
            ("MSSQL_MEMORY_NODES", numa_nodes::MSSQL_MEMORY_NODES_SOURCE),
            ("MYSQL_SCHEDULED_EVENTS", culprit_mysql_knowledge::jobs::SOURCE),
            ("NATIVE_FAILURES", NATIVE_FAILURES),
            ("OPEN_TRANSACTIONS", OPEN_TRANSACTIONS),
            ("PAGE_WAIT_TARGETS", PAGE_WAIT_TARGETS),
            ("PERFORMANCE_COUNTERS", PERFORMANCE_COUNTERS),
            ("PERSISTENT_VERSION_STORE", PERSISTENT_VERSION_STORE),
            ("QUERY_COMPILATION", QUERY_COMPILATION),
            ("QUERY_STORE", QUERY_STORE),
            ("SCHEDULERS", SCHEDULERS),
            ("SESSIONS", SESSIONS),
            ("SESSION_MEMORY", SESSION_MEMORY),
            ("STATEMENT_RUNTIME_CACHE", cache::CACHED_RUNTIME_READ_SOURCE),
            ("SUSPECT_PAGES", SUSPECT_PAGES),
            ("TABLES", TABLES),
            ("TASK_SPACE", TASK_SPACE),
            ("TIMESCALE_CONTINUOUS_AGGREGATES", timescale::TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE),
            ("TIMESCALE_JOBS", timescale::TIMESCALE_JOBS_SOURCE),
            ("TIMESCALE_JOB_RUNS", timescale::TIMESCALE_JOB_RUNS_SOURCE),
            ("WAITS", WAITS),
        ])
    }
}

impl crate::SnapshotDraft {
    /// Withheld or uninterpretable evidence remains an explicit gap rather than an empty successful read.
    pub fn record_unavailable_evidence(&mut self, source_id: &str, message: culprit_model::i18n::Message) {
        if let Ok(source) = SourceId::parse(source_id) {
            let outcome =
                SourceOutcome { source, state: SourceState::Unavailable, reason: Some(message.clone().into()) };
            if let Some(existing) = self.sources.iter_mut().find(|existing| existing.source == source_id) {
                *existing = outcome;
            } else {
                self.sources.push(outcome);
            }
        }
        if !self.notes.iter().any(|note| note.collector == source_id && note.message.message() == message) {
            self.notes.push(CollectorNote::recorded(source_id, message));
        }
    }
}

/// Attach portable coverage to a host snapshot.
pub trait CoverageExt {
    fn append_to(self, snapshot: &mut crate::SnapshotDraft);
}

impl CoverageExt for Coverage {
    fn append_to(self, snapshot: &mut crate::SnapshotDraft) {
        self.apply_to(&mut snapshot.server, &mut snapshot.notes, &mut snapshot.sources);
    }
}

impl crate::SnapshotDraft {
    pub fn source_outcome(&self, name: &str) -> Option<&SourceOutcome> {
        culprit_model::coverage::source_outcome(&self.sources, name)
    }

    /// Why one of these sources didn't deliver in full: its recorded outcome, partial or unavailable. Notes are prose,
    /// never read as a failure; a source the scan didn't record has no problem to report (and no clean result either).
    pub fn source_problem(&self, names: &[&str]) -> Option<String> {
        culprit_model::coverage::source_problem(&self.sources, names)
    }
}

#[cfg(test)]
mod tests {
    use super::{CoverageExt, Error, source_id};
    use culprit_model::Capability;
    use culprit_model::coverage::{Coverage, Source, SourceState};

    #[test]
    fn unimplemented_requested_shared_details_stay_unavailable_without_withdrawing_other_evidence() {
        let roster = culprit_portable_roster::builtin_roster();
        for engine in roster.engines().map(|owner| owner.id()) {
            let mut coverage = Coverage::with(vec![Capability::TableStats], vec![]);
            coverage.shared_resource_details_unavailable_in(engine.as_ref());
            let outcomes = coverage.outcomes();
            assert_eq!(outcomes.len(), 1);
            assert_eq!(outcomes[0].source, source_id::SHARED_RESOURCE_DETAILS);
            assert_eq!(outcomes[0].state, SourceState::Unavailable);
            assert!(
                outcomes[0]
                    .reason
                    .as_ref()
                    .and_then(culprit_model::LocalizedText::source)
                    .is_some_and(culprit_model::i18n::Message::is_translatable)
            );
            let (have, missing, notes) = coverage.finish();
            assert!(have.contains(&Capability::TableStats));
            assert!(missing.is_empty());
            assert_eq!(notes.len(), 1);
        }
    }

    #[test]
    fn unavailable_request_memory_does_not_withdraw_other_capabilities_or_claim_empty_measurements() {
        let mut coverage = Coverage::with(vec![Capability::TableStats], vec![]);
        coverage.request_memory_unavailable_in(culprit_portable_roster::engine_ids::POSTGRES.as_ref());
        let outcomes = coverage.outcomes();
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].source, source_id::CURRENT_REQUEST_MEMORY);
        assert_eq!(outcomes[0].state, SourceState::Unavailable);
        assert!(
            outcomes[0]
                .reason
                .as_ref()
                .and_then(culprit_model::LocalizedText::source)
                .is_some_and(culprit_model::i18n::Message::is_translatable)
        );
        let (have, missing, notes) = coverage.finish();
        assert_eq!(have, [Capability::TableStats]);
        assert!(missing.is_empty());
        assert_eq!(notes.len(), 1);
    }

    const INDEXES: Source = Source {
        name: "indexes",
        reads: "index statistics",
        delivers: &[Capability::IndexUsage, Capability::TableStats],
    };

    #[test]
    fn detail_collectors_retain_their_source_account() {
        let mut s: crate::SnapshotDraft =
            serde_json::from_str(include_str!("../../../fixtures/postgres-demo.json")).unwrap();
        s.sources.retain(|o| o.source != "indexes");
        let mut main = Coverage::default();
        main.read_rows(&INDEXES, Ok(vec![1]));
        main.append_to(&mut s);
        let mut detail = Coverage::default();
        detail.source_failed(&INDEXES, &Error::internal("details timed out"));
        detail.append_to(&mut s);
        assert_eq!(s.source_outcome("indexes").unwrap().state, SourceState::Partial);
        assert!(!s.server.has(Capability::IndexUsage));
        assert!(!s.server.has(Capability::TableStats));
        assert!(
            s.server
                .missing
                .iter()
                .any(|m| m.capability == Capability::IndexUsage && m.reason.text().contains("details timed out"))
        );
        assert_eq!(s.notes.len(), 1);
        let saved = serde_json::to_string(&s).unwrap();
        let loaded: crate::SnapshotDraft = serde_json::from_str(&saved).unwrap();
        assert_eq!(loaded.sources, s.sources);
        assert_eq!(loaded.source_problem(&["indexes"]).as_deref(), Some("details timed out"));
    }
}

#[cfg(test)]
mod workload_tests;
