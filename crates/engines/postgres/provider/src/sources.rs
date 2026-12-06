pub use culprit_postgres_knowledge::scan_sources::*;

#[cfg(test)]
mod archive_sources_tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn archive_sources_match_provider_coverage() {
        let roster = crate::native_roster();
        let owner = roster.require(&culprit_core::engine_ids::POSTGRES).unwrap();
        let declared =
            culprit_core::native_spec(owner).archive_placeholder_sources().iter().copied().collect::<BTreeSet<_>>();
        let mut expected = ALL.iter().map(|source| source.name).collect::<BTreeSet<_>>();
        // The focused readable-secondary recipe records its own shared recovery coverage ID.
        expected.insert(culprit_core::source_id::READABLE_SECONDARY_RECOVERY);
        expected.extend(culprit_core::source_id::ARCHIVE_FRAMEWORK_SOURCES);
        assert_eq!(declared, expected);
    }
}
