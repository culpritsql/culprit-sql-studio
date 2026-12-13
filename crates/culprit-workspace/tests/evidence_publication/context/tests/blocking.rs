use super::*;
use culprit_core::telemetry::MysqlQuestion;

#[tokio::test]
async fn focused_native_activity_publishes_its_boundary_and_opaque_parent_key_without_copying_original_context() {
    for (source, records) in culprit_workspace::capture_fixtures::blocking::blocking_evidence_cases() {
        let catalog = PhysicalCatalog::<culprit_evidence::analytical::test_support::JsonProjection>::new().unwrap();
        let recovery = culprit_workspace::capture_fixtures::Recovery::capture(
            "fixture:test",
            catalog.digest(),
            source.clone(),
            records,
            240_020,
        );
        let range = reopen(&recovery, &recovery.manifest.range_id).await.unwrap();
        let published = culprit_evidence::analytical::publication::input(&catalog, &range).unwrap();
        let public = &published["source"]["observation"];
        let Some((snapshot, result)) = source.observation.focused_blocking_result() else { unreachable!() };
        assert_eq!(public["kind"], "focused-blocking-context");
        assert_eq!(public["data"]["focus_key"], result.focus.key().unwrap());
        assert_eq!(public["data"]["snapshot"], serde_json::to_value(snapshot).unwrap());
        for (key, value) in [
            ("binding", serde_json::to_value(result.binding).unwrap()),
            ("membership", serde_json::to_value(result.membership).unwrap()),
            ("request_end", serde_json::to_value(result.request_end).unwrap()),
            ("closure", serde_json::to_value(&result.closure).unwrap()),
        ] {
            assert_eq!(public["data"][key], value, "{key}");
        }
        assert_eq!(published["_culprit"]["focus_key"], result.focus.key().unwrap());
        assert_eq!(published["_culprit"]["range_kind"], "focused");
        assert!(serde_json::from_value::<SourceObservation>(public.clone()).is_err());
        for private in ["focus", "original", "target", "partition", "statement", "parent"] {
            assert!(public["data"].get(private).is_none(), "{private}");
        }
        let encoded = serde_json::to_string(&published).unwrap();
        for private in [
            "private-blocking-native-member",
            "private-blocking-native-lineage",
            "SELECT id",
            "VACUUM orders",
            "fixture.invalid",
        ] {
            assert!(!encoded.contains(private), "{private}");
        }
    }
}

#[tokio::test]
async fn selected_ticket_context_projects_only_opaque_focus_execution_and_bounded_cohort_metadata() {
    let (source, records) = culprit_workspace::capture_fixtures::mysql_metadata_context::metadata_lock_context_evidence(
        culprit_workspace::capture_fixtures::mysql_metadata_context::MetadataLockContextCase::Mysql,
    );
    let catalog = PhysicalCatalog::<culprit_evidence::analytical::test_support::JsonProjection>::new().unwrap();
    let recovery = culprit_workspace::capture_fixtures::Recovery::capture(
        "fixture:metadata-context",
        catalog.digest(),
        source.clone(),
        records,
        982_921,
    );
    let range = reopen(&recovery, &recovery.manifest.range_id).await.unwrap();
    let published = culprit_evidence::analytical::publication::input(&catalog, &range).unwrap();
    let Some((_, header, result)) = source.observation.metadata_lock_context() else { panic!() };
    let public = &published["source"]["observation"];
    assert_eq!(public["kind"], "metadata-lock-context");
    assert_eq!(public["data"]["focus_key"], header.focus_key);
    assert_eq!(public["data"]["cohort_rows"], 3);
    assert_eq!(
        public["data"]["execution_key"],
        SourceReadExecutionScope::from_context(
            SourceReadQuestion::Mysql(MysqlQuestion::MetadataLockContext),
            &header.execution
        )
        .unwrap()
        .key()
        .unwrap()
    );
    assert_eq!(result.cohort.len(), 3);
    assert!(serde_json::from_value::<SourceObservation>(public.clone()).is_err());
    for key in ["execution", "result", "cohort", "original", "statement", "parent", "tickets"] {
        assert!(public["data"].get(key).is_none(), "{key}");
    }
    assert!(!published.to_string().contains("mdl-private-canary"));
    assert!(!published.to_string().contains("native-login-701"));
}
