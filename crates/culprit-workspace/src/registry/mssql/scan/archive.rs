use culprit_core::telemetry::{ReadMetricsRecorder, ReadProgress, ReadTaskOutcome, ReadWorkMetrics};
use culprit_mssql_provider::sources::{ALL, AVAILABILITY_GROUP_STATE, GEO_REPLICATION_LINKS};
use std::{collections::BTreeSet, time::Duration};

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

#[test]
fn read_work_summary_redacts_source_error_and_sql_canaries() {
    let owner = culprit_portable_roster::builtin_roster().require(&culprit_mssql_portable::ID).unwrap();
    let recorder = ReadMetricsRecorder::with_grammar(owner.grammar());
    let id = recorder.begin("SELECT N'private-native-stop-canary'");
    recorder.finish(
        id.as_deref(),
        Duration::ZERO,
        &ReadProgress::default(),
        &ReadTaskOutcome { failed: true, timed_out: false, cancelled: false, unconfirmed: true, stop_cause: None },
    );
    let metrics = ReadWorkMetrics::from(recorder.snapshot().unwrap());
    let summary = serde_json::to_string(&metrics.summary(None).unwrap()).unwrap();
    assert!(!summary.contains("private-native-stop-canary"));
    assert!(!summary.contains("private-source-error-canary"));
}
