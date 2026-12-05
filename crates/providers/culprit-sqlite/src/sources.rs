//! Scan sources come from the engine’s knowledge declarations.

pub use culprit_sqlite_knowledge::reads::SOURCES as ALL;
pub const QUERY_LOG: culprit_model::Source = culprit_model::Source::QUERY_LOG;

#[cfg(test)]
mod archive_sources_tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn archive_sources_match_provider_coverage() {
        let roster = culprit_portable_roster::builtin_roster();
        let owner = roster.require(&culprit_core::engine_ids::SQLITE).unwrap();
        let declared =
            culprit_core::native_spec(owner).archive_placeholder_sources().iter().copied().collect::<BTreeSet<_>>();
        let mut expected = ALL.iter().map(|source| source.name).collect::<BTreeSet<_>>();
        expected.extend(culprit_core::source_id::ARCHIVE_FRAMEWORK_SOURCES);
        assert_eq!(declared, expected);
    }
}
