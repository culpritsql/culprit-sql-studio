//! What a scan could read. A provider reads from sources: Query Store, the index usage view, pg_stat_statements,
//! performance_schema digests, the catalog… Each source either delivers a capability or doesn't, and one that fails
//! becomes a note and a locked capability with the reason and the fix, never a failed scan. Every provider keeps that
//! account with a [`Coverage`], so "what this login can see" means the same thing on every engine and checks that need
//! a missing capability are listed as locked instead of running on missing data.

use culprit_model::SourceId;
use culprit_model::coverage::{CollectorNote, Coverage, SourceOutcome, SourceState};
#[cfg(test)]
use culprit_model::error::Error;

/// The names of the sources that no single engine owns. An engine's own ones are declared beside its reads.
pub mod source_id {
    pub use culprit_model::coverage::sources::{
        CONSTRAINTS, FILE_CAPACITY, FILE_LATENCY, LOG_CAPACITY, NATIVE_FAILURES, OPEN_TRANSACTIONS, REPLICATION,
        RESOURCES, SEQUENCE_CAPACITY, SIGNALS, TEMP_CAPACITY, WAITS,
    };
    pub use culprit_protocol::{
        activity::ACTIVITY_SESSIONS_SOURCE as SESSIONS, scan_sources::ARCHIVE_FRAMEWORK_SOURCES,
    };
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::LazyLock;

    pub const QUERY_LOG: &str = culprit_model::Source::QUERY_LOG.name;
    pub const SHARED_RESOURCE_DETAILS: &str = culprit_model::Source::SHARED_RESOURCE_DETAILS.name;
    pub const CURRENT_REQUEST_MEMORY: &str = culprit_model::Source::CURRENT_REQUEST_MEMORY.name;

    /// Every name that a built-in engine declares or that the host records itself, sorted. Only these stay readable in
    /// a shared report.
    pub static ALL: LazyLock<BTreeSet<&'static str>> = LazyLock::new(|| {
        let host = ARCHIVE_FRAMEWORK_SOURCES.into_iter().chain([culprit_model::posture::POSTURE_SOURCE]);
        crate::engines::every_engine().flat_map(|own| own.sources.names()).chain(host).collect()
    });

    /// The names that the app's own code reads, written to `app/src/gen/source-ids.json`: the shared ones and those
    /// that an engine declares for it.
    pub fn exported_catalog() -> BTreeMap<&'static str, &'static str> {
        exported().collect()
    }

    pub(super) fn exported() -> impl Iterator<Item = (&'static str, &'static str)> {
        use culprit_model::coverage::sources::{FOREIGN_KEYS, INDEXES, TABLES};
        let shared = [
            ("CURRENT_REQUEST_MEMORY", CURRENT_REQUEST_MEMORY),
            ("FILE_CAPACITY", FILE_CAPACITY),
            ("FOREIGN_KEYS", FOREIGN_KEYS),
            ("INDEXES", INDEXES),
            ("NATIVE_FAILURES", NATIVE_FAILURES),
            ("OPEN_TRANSACTIONS", OPEN_TRANSACTIONS),
            ("SESSIONS", SESSIONS),
            ("TABLES", TABLES),
            ("WAITS", WAITS),
        ];
        shared.into_iter().chain(crate::engines::every_engine().flat_map(|own| own.sources.in_app).copied())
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
        self.apply_to(&mut snapshot.server, &mut snapshot.notes, &mut snapshot.sources, &mut snapshot.closed);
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
    fn the_app_gets_each_source_under_a_name_of_its_own() {
        assert_eq!(source_id::exported().count(), source_id::exported_catalog().len());
    }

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
        needs: &[],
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
