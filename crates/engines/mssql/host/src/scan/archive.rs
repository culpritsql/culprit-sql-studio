use culprit_core::telemetry::ReadWorkMetrics;
use culprit_model::{
    error::{Error, ErrorCode},
    error_detail::CollectionStop,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_mssql_provider::{
    native_test_support::scripted::{ScriptError, record_read_error_metrics},
    sources::{ALL, AVAILABILITY_GROUP_STATE, GEO_REPLICATION_LINKS},
};
use culprit_protocol::ReadStopCount;
use std::collections::BTreeSet;

#[test]
fn archive_sources_match_provider_coverage() {
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&culprit_mssql_portable::ID).unwrap();
    let declared = culprit_core::native_spec(owner).scan().sources().archive.iter().copied().collect::<BTreeSet<_>>();
    let mut expected = ALL.iter().map(|source| source.name).collect::<BTreeSet<_>>();
    // The replication descriptors keep their own retained coverage. The
    // history projection and the activity, plan, recovery and deadlock readers emit IDs outside ALL.
    let dedicated = [AVAILABILITY_GROUP_STATE.name, GEO_REPLICATION_LINKS.name];
    expected.retain(|source| !dedicated.contains(source));
    expected.extend([
        culprit_mssql::request_work::execution_profile::CURRENT_EXECUTION_PROFILE_SOURCE,
        culprit_model::coverage::sources::DEADLOCKS,
        culprit_protocol::READABLE_SECONDARY_RECOVERY_SOURCE,
        culprit_protocol::activity::ACTIVITY_SESSIONS_SOURCE,
        culprit_model::coverage::sources::WORKLOAD,
    ]);
    expected.extend(culprit_core::source_id::ARCHIVE_FRAMEWORK_SOURCES);
    assert_eq!(declared, expected);
}

#[test]
fn read_work_summary_redacts_source_error_and_sql_canaries() {
    let sql = "SELECT N'private-native-stop-canary'";
    for code in [ErrorCode::PermissionDenied, ErrorCode::ConnectionFailed, ErrorCode::QueryFailed, ErrorCode::Timeout] {
        for unconfirmed in [false, true] {
            let snapshot = record_read_error_metrics(
                sql,
                ScriptError::Source(Error::new(code, "private-source-error-canary")),
                unconfirmed,
            );
            assert!(snapshot.is_valid());
            assert_eq!(snapshot.templates.len(), 1);
            assert!(snapshot.templates[0].stop_causes.is_empty());
            assert_eq!(snapshot.templates[0].failures, 1);
            assert_eq!(snapshot.templates[0].timeouts, u32::from(code == ErrorCode::Timeout));
            assert_eq!(snapshot.templates[0].unconfirmed_cancellations, u32::from(unconfirmed));
            let snapshot_json = serde_json::to_string(&snapshot).unwrap();
            assert!(!snapshot_json.contains("private-native-stop-canary"));
            assert!(!snapshot_json.contains("private-source-error-canary"));

            let metrics = ReadWorkMetrics::from(snapshot);
            assert!(metrics.is_valid());
            let summary = metrics.summary(None).unwrap();
            assert!(summary.is_valid());
            assert_eq!(summary.templates.len(), 1);
            assert!(matches!(
                summary.templates[0].statement,
                DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted }
            ));
            let summary_json = serde_json::to_string(&summary).unwrap();
            assert!(!summary_json.contains("private-native-stop-canary"));
            assert!(!summary_json.contains("private-source-error-canary"));
        }
    }

    let stopped = record_read_error_metrics(sql, ScriptError::Stopped(CollectionStop::TimedOut), true);
    assert!(stopped.is_valid());
    assert_eq!(stopped.templates.len(), 1);
    assert_eq!(stopped.templates[0].stop_causes, [ReadStopCount { reason: CollectionStop::TimedOut, tasks: 1 }]);
    let summary = ReadWorkMetrics::from(stopped).summary(None).unwrap();
    assert!(summary.is_valid());
    assert_eq!(summary.templates.len(), 1);
    let summary_json = serde_json::to_string(&summary).unwrap();
    assert!(!summary_json.contains("private-native-stop-canary"));
}
