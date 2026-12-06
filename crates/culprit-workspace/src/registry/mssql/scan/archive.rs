use culprit_mssql_provider::sources::{ALL, AVAILABILITY_GROUP_STATE, GEO_REPLICATION_LINKS};
use std::collections::BTreeSet;

#[test]
fn archive_sources_match_provider_coverage() {
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&culprit_mssql_portable::ID).unwrap();
    let declared =
        culprit_core::native_spec(owner).archive_placeholder_sources().iter().copied().collect::<BTreeSet<_>>();
    let mut expected = ALL.iter().map(|source| source.name).collect::<BTreeSet<_>>();
    // The replication descriptors keep their own retained coverage. The
    // history projection and the activity, plan, recovery and deadlock readers emit IDs outside ALL.
    let dedicated = [AVAILABILITY_GROUP_STATE.name, GEO_REPLICATION_LINKS.name];
    expected.retain(|source| !dedicated.contains(source));
    expected.extend([
        culprit_core::source_id::CURRENT_EXECUTION_PROFILE,
        culprit_core::source_id::DEADLOCKS,
        culprit_core::source_id::READABLE_SECONDARY_RECOVERY,
        culprit_protocol::activity::ACTIVITY_SESSIONS_SOURCE,
        culprit_core::source_id::WORKLOAD,
    ]);
    expected.extend(culprit_core::source_id::ARCHIVE_FRAMEWORK_SOURCES);
    assert_eq!(declared, expected);
}
