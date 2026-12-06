use super::inspection;
use culprit_postgres_provider::sources::ALL;
use std::collections::BTreeSet;

#[test]
fn archive_sources_match_provider_coverage() {
    let roster = inspection::roster();
    let owner = roster.require(&culprit_postgres_portable::ID).unwrap();
    let declared =
        culprit_core::native_spec(owner).archive_placeholder_sources().iter().copied().collect::<BTreeSet<_>>();
    let mut expected = ALL.iter().map(|source| source.name).collect::<BTreeSet<_>>();
    // The focused readable-secondary recipe records its own shared recovery coverage ID.
    expected.insert(culprit_core::source_id::READABLE_SECONDARY_RECOVERY);
    expected.extend(culprit_core::source_id::ARCHIVE_FRAMEWORK_SOURCES);
    assert_eq!(declared, expected);
}
